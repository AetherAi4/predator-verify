// SPDX-License-Identifier: MIT
// Delegate all cryptographic arithmetic to an explicitly selected trusted local
// OpenSSL executable. No shell, network, library downloads or key generation.
use crate::json::{Result,require};
use std::{fs, io::{Read,Write}, path::{Path,PathBuf}, process::{Command, Stdio}, thread, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
const HEX:&[u8]=b"0123456789abcdef";
const PREFIX:[u8;12]=[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00];

pub fn hex(bytes:&[u8])->String {
    let mut s=String::with_capacity(bytes.len()*2);
    for &b in bytes {s.push(HEX[(b>>4)as usize]as char);s.push(HEX[(b&15)as usize]as char);}
    s
}
pub fn decode_hex(s:&str,len:usize)->Result<Vec<u8>> {
    require(s.len()==len*2,"invalid lowercase hexadecimal value")?;
    fn nib(b:u8)->Result<u8> {HEX.iter().position(|&h|h==b).map(|i|i as u8).ok_or("invalid lowercase hexadecimal value".into())}
    s.as_bytes().chunks_exact(2).map(|p|Ok((nib(p[0])?<<4)|nib(p[1])?)).collect()
}
// Strict little-endian scalar comparison, no arithmetic on private inputs.
pub fn scalar_ok(bytes:&[u8])->bool {
    let order=decode_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",32).unwrap();
    bytes.len()==32 && bytes.iter().rev().cmp(order.iter().rev())==std::cmp::Ordering::Less
}
fn b64_decode(s:&str)->Result<Vec<u8>> {
    const TABLE:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    require(!s.is_empty()&&s.len()%4==0,"invalid PEM base64 length")?;
    let chars=s.as_bytes();let mut out=Vec::new();
    for (i,p) in chars.chunks_exact(4).enumerate() {
        let final_group=(i+1)*4==chars.len();
        let pad=if p[2]==b'='&&p[3]==b'=' {2}else if p[3]==b'=' {1}else {0};
        require(pad==0||final_group,"invalid PEM padding position")?;
        let mut v=0u32;
        for (j,&b) in p.iter().enumerate() {
            let n=if j>=4-pad {0}else{TABLE.iter().position(|&x|x==b).ok_or("invalid PEM base64 byte")? as u32};
            v=(v<<6)|n;
        }
        out.push((v>>16)as u8);
        if pad<2 {out.push((v>>8)as u8);}
        if pad<1 {out.push(v as u8);}
    }
    Ok(out)
}
fn canonical_key_point(raw:&[u8])->bool {
    const SMALL:[&str;10]=[
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    if raw.len()!=32 {return false;}
    let mut y=raw.to_vec();y[31]&=127;
    let mut p=[255u8;32];p[0]=237;p[31]=127;
    y.iter().rev().cmp(p.iter().rev())==std::cmp::Ordering::Less && !SMALL.contains(&hex(raw).as_str())
}
pub fn key_der(input:&[u8])->Result<Vec<u8>> {
    require(!input.is_empty()&&input.len()<=4096,"invalid key size")?;
    let text=std::str::from_utf8(input).map_err(|_|"invalid public-key PEM")?;
    let body=text.strip_prefix("-----BEGIN PUBLIC KEY-----\r\n")
        .or_else(||text.strip_prefix("-----BEGIN PUBLIC KEY-----\n")).ok_or("expected Ed25519 SPKI PEM")?;
    let body=body.trim_end_matches(['\r','\n']);
    let body=body.strip_suffix("\r\n-----END PUBLIC KEY-----")
        .or_else(||body.strip_suffix("\n-----END PUBLIC KEY-----")).ok_or("expected Ed25519 SPKI PEM")?;
    let der=b64_decode(&body.replace(['\r','\n'],""))?;
    require(der.len()==44&&der.starts_with(&PREFIX)&&canonical_key_point(&der[12..]),"expected canonical non-small-order Ed25519 SPKI key")?;
    Ok(der)
}
pub fn read_bounded(path:&Path,max:usize)->Result<Vec<u8>> {
    let file=fs::File::open(path).map_err(|_|"could not read input file")?;
    let mut out=Vec::new();
    file.take((max+1)as u64).read_to_end(&mut out).map_err(|_|"could not read input file")?;
    require(!out.is_empty()&&out.len()<=max,"invalid input file size")?;
    Ok(out)
}
pub struct Crypto { exe:PathBuf, dir:PathBuf }
impl Crypto {
    pub fn open(exe:PathBuf, scratch:PathBuf)->Result<Self> {
        require(exe.is_absolute()&&exe.is_file(),"specify an absolute path to a vetted local OpenSSL executable")?;
        require(scratch.is_absolute()&&scratch.is_dir(),"specify an absolute existing private scratch directory")?;
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"clock unavailable")?.as_nanos();
        // create_dir is exclusive, not a predictable overwrite or recursive operation.
        let dir=scratch.join(format!("pv-rust-{}-{nonce}",std::process::id()));
        let mut builder=fs::DirBuilder::new();
        #[cfg(unix)]
        {use std::os::unix::fs::DirBuilderExt;builder.mode(0o700);}
        builder.create(&dir).map_err(|_|"cannot create exclusive verification scratch directory")?;
        Ok(Self{exe,dir})
    }
    fn scratch_write(&self,name:&str,data:&[u8])->Result<()> {
        let path=self.dir.join(name);
        if path.exists() {fs::remove_file(&path).map_err(|_|"unable to clear scratch data")?;}
        let mut opts=fs::OpenOptions::new();opts.write(true).create_new(true);
        #[cfg(unix)]
        {use std::os::unix::fs::OpenOptionsExt;opts.mode(0o600);}
        let mut f=opts.open(&path).map_err(|_|"unable to create scratch file")?;
        f.write_all(data).map_err(|_|"unable to write scratch data".to_owned())
    }
    fn run(&self,args:&[&str])->Result<()> {
        let mut child=Command::new(&self.exe).args(args).current_dir(&self.dir)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().map_err(|_|"cannot execute trusted local OpenSSL provider")?;
        let start=Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status))=>return require(status.success(),"local OpenSSL cryptographic operation refused"),
                Ok(None)=>{},
                Err(_)=>{let _=child.kill();let _=child.wait();return Err("local OpenSSL child status unavailable".into());}
            }
            if start.elapsed()>Duration::from_secs(15) {
                let _=child.kill();let _=child.wait();return Err("local OpenSSL operation timed out".into());
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    pub fn digest(&mut self,data:&[u8])->Result<String> {
        self.scratch_write("message.bin",data)?;
        let out=self.dir.join("digest.bin");
        if out.exists() {fs::remove_file(&out).map_err(|_|"unable to clear old digest")?;}
        self.run(&["dgst","-sha256","-binary","-out","digest.bin","message.bin"])?;
        let raw=read_bounded(&out,32)?;require(raw.len()==32,"sha256 digest length mismatch")?;
        Ok("sha256:".to_owned()+&hex(&raw))
    }
    pub fn install_public_key(&mut self,der:&[u8])->Result<()> { self.scratch_write("key.der",der) }
    pub fn verify(&mut self,message:&[u8],signature:&[u8])->Result<()> {
        self.scratch_write("message.bin",message)?;
        self.scratch_write("signature.bin",signature)?;
        self.run(&["pkeyutl","-verify","-pubin","-keyform","DER","-inkey","key.der","-sigfile","signature.bin","-rawin","-in","message.bin"])
            .map_err(|_|"assessment signature did not verify with trusted local OpenSSL".into())
    }
}
impl Drop for Crypto {
    fn drop(&mut self) {
        for name in ["message.bin","digest.bin","key.der","signature.bin"] { let _=fs::remove_file(self.dir.join(name));}
        let _=fs::remove_dir(&self.dir);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn bounds() {
        assert!(scalar_ok(&[0;32]));assert!(!scalar_ok(&[255;32]));
        let order=decode_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",32).unwrap();
        assert!(!scalar_ok(&order));
        assert!(!canonical_key_point(&[0;32]));
        assert!(!canonical_key_point(&[255;32]));
        assert_eq!(b64_decode("Zm9v").unwrap(),b"foo");
        assert!(b64_decode("Zg==AAAA").is_err());
    }
}

