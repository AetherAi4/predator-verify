// SPDX-License-Identifier: MIT
use crate::json::{self, J, Result, count, obj, require, s, canonical};
use crate::crypto::{Crypto, decode_hex, key_der, scalar_ok};
use std::collections::{BTreeMap, BTreeSet};

const SNAPSHOT:&str="predator.verify-assessment/v1";
const HISTORY:&str="predator.verify-assessment-history/v1";
const PINS:&str="predator.verify-assessment-pins/v1";
const REPORT:&str="predator.verify-assessment-review/v1";
pub const MAX_BYTES:usize=8*1024*1024;
const MAX_SWEEPS:usize=64;
const MAX_ROWS:usize=256;
type Rows<'a>=BTreeMap<String,&'a J>;
fn eq(j:&J,x:&str)->bool { j.s()==Some(x) }
fn digest(j:&J)->bool { j.s().is_some_and(|s|s.len()==71 && s.starts_with("sha256:") && s[7..].bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f'))) }
fn id(j:&J)->bool {
    j.s().is_some_and(|v| (1..=64).contains(&v.len()) &&
      v.as_bytes()[0].is_ascii_alphanumeric() &&
      v.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'_'|b'.'|b'-')))
}
fn time(j:&J)->bool { j.n().is_some_and(|n|(0..253402300800000).contains(&n)) }
fn nullable_digest(j:&J)->bool { *j==J::Null||digest(j) }
fn row_key(r:&J)->String { format!("{}/{}",r.get("check").s().unwrap(),r.get("asset").s().unwrap()) }
fn check_statement(st:&J)->Result<()> {
    require(st.fields(&["schema","assessment","sequence","previous","at_ms","complete","source_digest","rows"])
      && eq(st.get("schema"),SNAPSHOT)&&id(st.get("assessment"))
      && st.get("sequence").n().is_some_and(|n|(0..MAX_SWEEPS as i64).contains(&n))
      && nullable_digest(st.get("previous"))&&time(st.get("at_ms"))
      && st.get("complete").b().is_some()&&digest(st.get("source_digest"))
      && st.get("rows").a().is_some_and(|r|r.len()<=MAX_ROWS),"invalid assessment statement")?;
    let mut keys=BTreeSet::new();
    for r in st.get("rows").a().unwrap() {
        let observed=r.get("observed_ms");
        let expires=r.get("expires_ms");
        require(r.fields(&["asset","check","answer","context","evidence","observed_ms","expires_ms","cached"])
          &&id(r.get("asset"))&&id(r.get("check"))
          &&matches!(r.get("answer").s(),Some("matches"|"different"|"unknown"))
          &&digest(r.get("context"))&&nullable_digest(r.get("evidence"))
          &&time(observed)&&observed.n()<=st.get("at_ms").n()
          &&(*expires==J::Null||(time(expires)&&expires.n()>observed.n()))
          &&r.get("cached").b().is_some(),"invalid observation")?;
        require(eq(r.get("answer"),"unknown")||(*r.get("evidence")!=J::Null&&*expires!=J::Null),
            "determinate observation needs evidence and expiry")?;
        require(keys.insert(row_key(r)),"duplicate check/asset observation")?;
    }
    Ok(())
}
fn check_pins(p:&J)->Result<()> {
    require(p.fields(&["schema","assessment","key","head","baseline","cutoff_ms"])&&eq(p.get("schema"),PINS)
        &&id(p.get("assessment"))&&digest(p.get("key"))&&digest(p.get("head"))
        &&nullable_digest(p.get("baseline"))&&time(p.get("cutoff_ms")), "invalid site pins")
}
pub fn fingerprint(c:&mut Crypto,v:&J)->Result<String> { c.digest(canonical(v).as_bytes()) }
pub fn verify(c:&mut Crypto,h_raw:&[u8],p_raw:&[u8],k_raw:&[u8])->Result<J> {
    let h=json::parse(h_raw,MAX_BYTES)?;
    let p=json::parse(p_raw,8192)?;
    check_pins(&p)?;
    let der=key_der(k_raw)?;
    require(eq(p.get("key"),&c.digest(&der)?),"trusted key does not match site pins")?;
    c.install_public_key(&der)?;
    require(h.fields(&["schema","snapshots"])&&eq(h.get("schema"),HISTORY)&&
      h.get("snapshots").a().is_some_and(|a|(1..=MAX_SWEEPS).contains(&a.len())),"invalid assessment history")?;
    let mut statements=Vec::new(); let mut previous=J::Null; let mut earlier=-1;
    let mut baseline=None;
    for (i,e) in h.get("snapshots").a().unwrap().iter().enumerate() {
        require(e.fields(&["alg","statement","signature"])&&eq(e.get("alg"),"ed25519"),"invalid envelope")?;
        let sig=decode_hex(e.get("signature").s().ok_or("invalid signature")?,64)?;
        require(scalar_ok(&sig[32..]),"invalid signature scalar")?;
        let st=e.get("statement"); check_statement(st)?;
        let at=st.get("at_ms").n().unwrap();
        require(st.get("assessment")==p.get("assessment")&&st.get("sequence").n()==Some(i as i64)
            &&st.get("previous")==&previous&&at>earlier&&Some(at)<=p.get("cutoff_ms").n(),"assessment chain, identity or time mismatch")?;
        let mut message=SNAPSHOT.as_bytes().to_vec(); message.push(0);
        message.extend(canonical(st).as_bytes());
        c.verify(&message,&sig)?;
        previous=s(&fingerprint(c,e)?); earlier=at;
        statements.push(st);
        if &previous==p.get("baseline") {
            require(st.get("complete").b()==Some(true)&&!st.get("rows").a().unwrap().is_empty(),"selected baseline must be complete and nonempty")?;
            baseline=Some(st);
        }
    }
    require(&previous==p.get("head"),"history does not match pinned head")?;
    require(*p.get("baseline")==J::Null||baseline.is_some(),"selected baseline absent")?;
    let pin_digest=fingerprint(c,&p)?;
    Ok(project(&statements,baseline,&p,&pin_digest))
}
fn rows(st:Option<&J>)->Rows<'_> {
    st.map(|st|st.get("rows").a().unwrap().iter().map(|r|(row_key(r),r)).collect()).unwrap_or_default()
}
fn status(r:&J,at:i64)->&str {
    if r.get("expires_ms").n().is_some_and(|n|n<=at) {"expired"}
    else if eq(r.get("answer"),"unknown") {"unknown"}
    else if r.get("cached").b()==Some(true) {"cached"}
    else { r.get("answer").s().unwrap() }
}
fn transition(old:Option<&J>,now:Option<&J>,prior:Option<&J>,latest:&J,expected:Option<&J>,cutoff:i64)->&'static str {
    let Some(now)=now else {return "absent"};
    if latest.get("complete").b()!=Some(true)||prior.is_some_and(|p|p.get("complete").b()!=Some(true)) {return "incomplete";}
    if old.is_some_and(|r|r.get("context")!=now.get("context"))||expected.is_some_and(|r|r.get("context")!=now.get("context")) {return "context_changed";}
    match status(now,cutoff) {"unknown"=>return "unknown","expired"=>return "expired","cached"=>return "cached",_=>{}}
    let Some(old)=old else {return "first"};
    match status(old,prior.unwrap().get("at_ms").n().unwrap()) {
        "unknown"=>return "previous_unknown","expired"=>return "previous_expired","cached"=>return "previous_cached",_=>{}
    }
    if old.get("evidence")==now.get("evidence")||now.get("observed_ms").n()<=old.get("observed_ms").n() {return "no_new_evidence";}
    match (old.get("answer").s(),now.get("answer").s()) {
        (Some("matches"),Some("matches"))=>"still_matching",
        (Some("matches"),Some("different"))=>"newly_different",
        (Some("different"),Some("matches"))=>"now_matches",
        (Some("different"),Some("different"))=>"still_different",
        _=>"unknown",
    }
}
fn guidance(current:&J,change:&str,membership:Option<&str>)->(String,String,String) {
    if *current==J::Null {
        return ("No result in the latest supplied assessment.".into(),"Current condition and reason for omission.".into(),
        "Request a current observation or explicitly review the expected scope.".into());
    }
    let (mut fact,mut ask)=match current.get("status").s().unwrap() {
        "matches"=>("Reported observation matches its approved context.","No further evidence requested for this result."),
        "different"=>("Reported observation differs from its approved context.","Ask the owner to review the recorded difference."),
        "expired"=>("Evidence expired at the review cutoff.","Request fresh evidence."),
        "unknown"=>("The producer reported an inconclusive observation.","Request a complete verified observation."),
        "cached"=>("The producer reused an earlier observation.","Request a new observation."),
        _=>unreachable!("validated observation"),
    };
    let mut gap="Current service health and independent confirmation.".to_owned();
    if change=="now_matches" {fact="A newer observation matches where the earlier observation differed.";}
    if matches!(change,"incomplete"|"context_changed"|"previous_unknown"|"previous_expired"|"previous_cached"|"no_new_evidence") {
        gap="A comparable change has not been established. ".to_owned()+&gap;
        ask=match change {"context_changed"=>"Confirm the approved comparison context.","incomplete"=>"Request a completed assessment.",_=>"Request new comparable evidence."};
    }
    if membership==Some("additional")&&ask.starts_with("No further") {ask="Confirm whether this check should enter the expected list.";}
    (fact.into(),gap,ask.into())
}
fn project(statements:&[&J],baseline:Option<&J>,p:&J,pin_digest:&str)->J {
    let latest=*statements.last().unwrap();
    let prior=statements.len().checked_sub(2).map(|i|statements[i]);
    let old=rows(prior);let now=rows(Some(latest));let expected=rows(baseline);
    let keys:BTreeSet<&String>=old.keys().chain(now.keys()).chain(expected.keys()).collect();
    let cutoff=p.get("cutoff_ms").n().unwrap();
    let slot=|r:Option<&J>,st:Option<&J>| -> J {
        match r {
            Some(J::Obj(o))=>{
                let st=st.unwrap();
                let at=if std::ptr::eq(st,latest){cutoff}else{st.get("at_ms").n().unwrap()};
                let mut o=o.clone(); o.insert("status".into(),s(status(r.unwrap(),at))); J::Obj(o)
            }
            _=>J::Null,
        }
    };
    let mut result=Vec::new();
    for k in keys {
        let a=old.get(k).copied();let b=now.get(k).copied();let e=expected.get(k).copied();
        let membership=baseline.map(|_|if e.is_some() {if b.is_some() {"reported"}else{"missing"}}else if b.is_some() {"additional"}else{"previous_only"});
        let change=transition(a,b,prior,latest,e,cutoff);
        let current=slot(b,Some(latest));
        let (fact,gap,request)=guidance(&current,change,membership);
        let row=b.or(a).or(e).unwrap();
        result.push(obj(&[("asset",row.get("asset").clone()),("check",row.get("check").clone()),
          ("membership",membership.map(s).unwrap_or(J::Null)),("change",s(change)),("expected",slot(e,baseline)),
          ("previous",slot(a,prior)),("latest",current),("fact",s(&fact)),("gap",s(&gap)),("request",s(&request))]));
    }
    let mcount=|m:&str|count(result.iter().filter(|r|eq(r.get("membership"),m)).count());
    let bstat=|value:J|if baseline.is_some(){value}else{J::Null};
    let summary=obj(&[("reported",count(now.len())),("expected",bstat(count(expected.len()))),
        ("expected_reported",bstat(mcount("reported"))),("missing",bstat(mcount("missing"))),
        ("additional",bstat(mcount("additional"))),
        ("no_longer_reported",prior.map(|_|count(old.keys().filter(|k|!now.contains_key(*k)).count())).unwrap_or(J::Null))]);
    obj(&[("schema",s(REPORT)),("assessment",p.get("assessment").clone()),("head",p.get("head").clone()),
      ("baseline",p.get("baseline").clone()),("key",p.get("key").clone()),("pins_digest",s(pin_digest)),
      ("cutoff_ms",p.get("cutoff_ms").clone()),("complete",latest.get("complete").clone()),
      ("latest_sequence",latest.get("sequence").clone()),("previous_sequence",prior.map(|st|st.get("sequence").clone()).unwrap_or(J::Null)),
      ("summary",summary),("rows",J::Arr(result)),("trust",s("producer_signature_verified_by_cli")),
      ("custody",s("not_assessed")),
      ("limitation",s("The producer attests to these observations. Original evidence, current health, repair and custody are not independently verified."))])
}

