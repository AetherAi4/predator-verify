// SPDX-License-Identifier: MIT
// Intentionally dependency-free JSON subset: strict UTF-8, safe integers,
// duplicate-name rejection, bounded nesting, canonical ASCII encoding.
use std::collections::BTreeMap;
use std::fmt::Write;
pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum J {
    Null, Bool(bool), Num(i64), Str(String), Arr(Vec<J>), Obj(BTreeMap<String, J>),
}
static NULL: J = J::Null;
impl J {
    pub fn s(&self) -> Option<&str> {
        if let J::Str(s)=self { Some(s) } else { None }
    }
    pub fn n(&self) -> Option<i64> {
        if let J::Num(n)=self { Some(*n) } else { None }
    }
    pub fn b(&self) -> Option<bool> {
        if let J::Bool(b)=self { Some(*b) } else { None }
    }
    pub fn a(&self) -> Option<&[J]> {
        if let J::Arr(a)=self { Some(a) } else { None }
    }
    pub fn get(&self, k: &str) -> &J {
        if let J::Obj(o)=self { o.get(k).unwrap_or(&NULL) } else { &NULL }
    }
    pub fn fields(&self, keys: &[&str]) -> bool {
        matches!(self,J::Obj(o) if o.len()==keys.len() && keys.iter().all(|k|o.contains_key(*k)))
    }
}
pub fn obj(fields: &[(&str, J)]) -> J {
    J::Obj(fields.iter().map(|(k,v)|((*k).to_owned(),v.clone())).collect())
}
pub fn s(v: &str) -> J { J::Str(v.to_owned()) }
pub fn count(n: usize) -> J { J::Num(n as i64) }
pub fn require(ok: bool, reason: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(reason.to_owned()) }
}
pub fn parse(raw: &[u8], max: usize) -> Result<J> {
    require(!raw.is_empty() && raw.len() <= max,"input size invalid")?;
    let text=std::str::from_utf8(raw).map_err(|_|"invalid UTF-8".to_owned())?;
    let mut p=Parser{text, i:0};
    let j=p.value(0)?;
    p.ws();
    require(p.i==text.len(),"trailing JSON data")?;
    Ok(j)
}
struct Parser<'a> { text: &'a str, i: usize }
impl Parser<'_> {
    fn peek(&self) -> Option<u8> { self.text.as_bytes().get(self.i).copied() }
    fn ws(&mut self) { while matches!(self.peek(),Some(b' '|b'\t'|b'\r'|b'\n')) { self.i+=1; } }
    fn take(&mut self,b:u8)->bool { if self.peek()==Some(b) { self.i+=1; true } else { false } }
    fn expect(&mut self,b:u8)->Result<()> { require(self.take(b),"invalid JSON delimiter") }
    fn literal(&mut self,t:&str,v:J)->Result<J> {
        require(self.text[self.i..].starts_with(t),"invalid JSON literal")?;
        self.i+=t.len(); Ok(v)
    }
    fn value(&mut self,depth:usize)->Result<J> {
        self.ws();
        match self.peek() {
            Some(b'{') | Some(b'[') => {
                require(depth<64,"JSON nesting too deep")?;
                if self.take(b'{') {
                    let mut o=BTreeMap::new(); self.ws();
                    if self.take(b'}') { return Ok(J::Obj(o)); }
                    loop {
                        self.ws(); let key=self.string()?; self.ws(); self.expect(b':')?;
                        let v=self.value(depth+1)?;
                        require(o.insert(key,v).is_none(),"duplicate JSON member")?;
                        self.ws(); if self.take(b'}') { break; } self.expect(b',')?;
                    }
                    Ok(J::Obj(o))
                } else {
                    self.expect(b'[')?; let mut a=Vec::new(); self.ws();
                    if self.take(b']') { return Ok(J::Arr(a)); }
                    loop { a.push(self.value(depth+1)?); self.ws(); if self.take(b']') { break; } self.expect(b',')?; }
                    Ok(J::Arr(a))
                }
            }
            Some(b'"')=>Ok(J::Str(self.string()?)),
            Some(b'n')=>self.literal("null",J::Null),
            Some(b't')=>self.literal("true",J::Bool(true)),
            Some(b'f')=>self.literal("false",J::Bool(false)),
            Some(b'-'|b'0'..=b'9')=>self.number(),
            _=>Err("invalid JSON value".to_owned()),
        }
    }
    fn number(&mut self)->Result<J> {
        let start=self.i; self.take(b'-');
        if self.take(b'0') { require(!matches!(self.peek(),Some(b'0'..=b'9')),"leading zero")?; }
        else {
            require(matches!(self.peek(),Some(b'1'..=b'9')),"invalid integer")?;
            while matches!(self.peek(),Some(b'0'..=b'9')) { self.i+=1; }
        }
        require(!matches!(self.peek(),Some(b'.'|b'e'|b'E')),"noninteger JSON value")?;
        let n=self.text[start..self.i].parse::<i64>().map_err(|_|"invalid integer".to_owned())?;
        require((-9007199254740991..=9007199254740991).contains(&n),"unsafe integer")?;
        Ok(J::Num(n))
    }
    fn u16(&mut self)->Result<u16> {
        let mut n=0u16;
        for _ in 0..4 {
            let c=self.peek().ok_or("truncated Unicode escape")?;
            let v=match c {b'0'..=b'9'=>c-b'0',b'a'..=b'f'=>c-b'a'+10,b'A'..=b'F'=>c-b'A'+10,_=>return Err("invalid Unicode escape".to_owned())};
            self.i+=1; n=n*16+v as u16;
        }
        Ok(n)
    }
    fn string(&mut self)->Result<String> {
        self.expect(b'"')?; let mut out=String::new();
        loop {
            let c=self.peek().ok_or("unterminated JSON string")?;
            match c {
                b'"'=>{self.i+=1; return Ok(out);}
                b'\\'=>{
                    self.i+=1; let esc=self.peek().ok_or("truncated JSON escape")?; self.i+=1;
                    out.push(match esc {
                        b'"'=>'"',b'\\'=>'\\',b'/'=>'/',b'b'=>'\x08',b'f'=>'\x0c',b'n'=>'\n',b'r'=>'\r',b't'=>'\t',
                        b'u'=>{
                            let hi=self.u16()?;
                            let cp=if (0xd800..=0xdbff).contains(&hi) {
                                self.expect(b'\\')?; self.expect(b'u')?; let lo=self.u16()?;
                                require((0xdc00..=0xdfff).contains(&lo),"invalid surrogate pair")?;
                                0x10000+(((hi as u32)-0xd800)<<10)+(lo as u32-0xdc00)
                            } else {hi as u32};
                            char::from_u32(cp).ok_or("invalid Unicode scalar")?
                        }
                        _=>return Err("invalid JSON escape".to_owned()),
                    });
                }
                0..=31=>return Err("control character in JSON string".to_owned()),
                _=>{let ch=self.text[self.i..].chars().next().ok_or("invalid JSON string")?; self.i+=ch.len_utf8(); out.push(ch);}
            }
        }
    }
}
fn quote(text:&str,out:&mut String) {
    out.push('"');
    for c in text.encode_utf16() {
        match c {
            34=>out.push_str("\\\""),92=>out.push_str("\\\\"),
            8=>out.push_str("\\b"),9=>out.push_str("\\t"),10=>out.push_str("\\n"),
            12=>out.push_str("\\f"),13=>out.push_str("\\r"),
            32..=126=>out.push(char::from_u32(c as u32).unwrap()),
            _=>{write!(out,"\\u{c:04x}").unwrap();}
        }
    }
    out.push('"');
}
fn encode(value:&J,out:&mut String) {
    match value {
        J::Null=>out.push_str("null"),J::Bool(v)=>out.push_str(if *v {"true"}else{"false"}),
        J::Num(v)=>{write!(out,"{v}").unwrap();},J::Str(v)=>quote(v,out),
        J::Arr(a)=>{out.push('['); for (i,v) in a.iter().enumerate(){if i!=0{out.push(',');} encode(v,out);} out.push(']');},
        J::Obj(o)=>{out.push('{'); for (i,(k,v)) in o.iter().enumerate(){if i!=0{out.push(',');} quote(k,out);out.push(':');encode(v,out);} out.push('}');},
    }
}
pub fn canonical(v:&J)->String { let mut out=String::new();encode(v,&mut out);out }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn canonical_and_strict() {
        let v=parse(br#"{ "z":0, "a": ["\uD83D\uDE00",true,null,"\n","\u007f",-0] }"#,1024).unwrap();
        assert_eq!(canonical(&v),r#"{"a":["\ud83d\ude00",true,null,"\n","\u007f",0],"z":0}"#);
        for raw in [r#"{"a":0,"\u0061":1}"#,"[1.0]","[01]","[1e1]","[9007199254740992]",r#""\ud800""#,"[] true","[1,]"] {
            assert!(parse(raw.as_bytes(),1024).is_err(),"{raw}");
        }
        assert!(parse(&[0xff],1024).is_err());
        assert!(parse(("[".repeat(65)+&"]".repeat(65)).as_bytes(),1024).is_err());
    }
}
