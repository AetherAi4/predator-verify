// SPDX-License-Identifier: MIT
// Unit checks of actual UI source with a tiny DOM model. These exercise view-state
// logic, not browser compatibility, Web Crypto, rendering, or human accessibility.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const app = readFileSync(new URL('app.js', import.meta.url), 'utf8');
const boundary = app.indexOf('for (const [name, icon] of views)');
assert.ok(boundary > 0);
const createApp = new Function('document','canonical','fingerprint','verifyHistory','DEMO','MAX_BYTES','utf8','require',
  app.slice(0,boundary) + '\nreturn {reviewPriority,filtered,clearReview,openReview,render,navigate,getSession:()=>session};');
function fixture() {
  const report = {assessment:'synthetic',complete:true,cutoff_ms:3000,
    summary:{reported:85,expected:85,missing:0,additional:0},
    rows:Array.from({length:85},(_,i)=>({asset:'asset-'+String(i).padStart(2,'0'),
      check:'baseline',change:'first',membership:'reported',latest:{status:'matches'},
      fact:'observed',gap:'unknown',request:'next'})),
    limitation:'producer only'};
  const ids = new Map();
  class Element {
    constructor(tag,content='') {
      this.tagName=tag; this.children=[]; this.attributes={}; this.dataset={};
      this.listeners={}; this._text=content; this.value=''; this.disabled=false;
      this.hidden=false; this.files=[];
    }
    set textContent(value) {this._text=String(value);this.children=[];}
    get textContent() {return this._text+this.children.map(c=>typeof c==='string'?c:c.textContent).join('');}
    get firstChild() {return this.children[0];}
    append(...children) {this.children.push(...children);}
    prepend(...children) {this.children.unshift(...children);}
    replaceChildren(...children) {this.children=children;this._text='';}
    setAttribute(key,value) {this.attributes[key]=String(value);}
    removeAttribute(key) {delete this.attributes[key];}
    addEventListener(event,action) {this.listeners[event]=action;}
    fire(event) {this.listeners[event]?.({preventDefault(){}});}
    focus() {doc.activeElement=this;}
    reset() {this.resetCount=(this.resetCount||0)+1;}
  }
  const doc = {getElementById(id) {if(!ids.has(id)) ids.set(id,new Element('div'));return ids.get(id);},
    createElement(tag) {return new Element(tag);},addEventListener(){},activeElement:null};
  const app = createApp(doc,JSON.stringify,async()=> 'sha256:stub',async arg=>{
    if(arg==='bad') throw Error('bad signature');
    return {report,timeline:[]};
  },{},8e6,{encode:value=>({length:value.length})},(ok,msg)=>{if(!ok)throw Error(msg);});
  return {doc,app,report,Element};
}

test('filtered views bound visible rows and reset pagination on query changes',()=>{
  const {doc,app,report,Element}=fixture();
  const [controls,status,pager,list]=app.filtered(report,'change','All changes',
    rows=>new Element('div',rows.map(r=>r.asset).join(', ')));
  const [previous,next]=pager.children;
  const input=controls.children[0].children[1];
  const reset=controls.children[2];
  assert.match(status.textContent,/1–40/);
  assert.equal(previous.disabled,true);
  assert.equal(next.disabled,false);
  next.fire('click');
  assert.match(status.textContent,/41–80/);
  next.fire('click');
  assert.match(status.textContent,/81–85/);
  assert.equal(next.disabled,true);
  input.value='asset-84';input.fire('input');
  assert.match(status.textContent,/1–1/);
  assert.equal(list.textContent,'asset-84');
  assert.equal(pager.hidden,true);
  input.value='absent';input.fire('input');
  assert.match(status.textContent,/0 of 85/);
  assert.match(list.textContent,/No checks/);
  reset.fire('click');
  assert.match(status.textContent,/1–40/);
  assert.equal(doc.activeElement,input);
});
test('review priority places missing and differing observations before stale or matching ones',()=>{
  const {app}=fixture();
  assert.ok(app.reviewPriority({membership:'missing',latest:null})<
    app.reviewPriority({membership:'reported',latest:{status:'different'}}));
  assert.ok(app.reviewPriority({latest:{status:'different'}})<
    app.reviewPriority({latest:{status:'expired'}}));
  assert.ok(app.reviewPriority({latest:{status:'expired'}})<
    app.reviewPriority({latest:{status:'matches'}}));
});
test('verification refusal and clear reset stale UI state; populated views retain custody limits',async()=>{
  const {doc,app}=fixture();
  const view=doc.getElementById('view'), notice=doc.getElementById('notice');
  await app.openReview(()=>['good'],true,false);
  assert.ok(app.getSession());
  assert.match(view.textContent,/Integrity verified/);
  app.navigate('Findings',false);
  assert.match(view.textContent,/Custody not assessed/);
  await app.openReview(()=>['bad'],false,true);
  assert.equal(app.getSession(),null);
  assert.doesNotMatch(view.textContent,/Integrity verified/);
  assert.match(notice.textContent,/Verification refused/);
  assert.equal(doc.activeElement,notice);
  await app.openReview(()=>['good'],true,false);
  app.clearReview();
  assert.equal(app.getSession(),null);
  assert.doesNotMatch(view.textContent,/Integrity verified/);
  assert.match(notice.textContent,/cleared/);
  assert.ok(doc.getElementById('import-form').resetCount>=3);
});
