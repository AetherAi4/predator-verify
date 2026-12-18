// SPDX-License-Identifier: MIT
mod json;
mod crypto;
mod coverage;
use std::{env,path::PathBuf};
use json::{Result,canonical,require};
use crypto::{Crypto,read_bounded};
fn run()->Result<()> {
    let args:Vec<_>=env::args_os().skip(1).collect();
    if args.len()==1 && (args[0]=="--help"||args[0]=="-h") {
        println!("predator-verify-rust verify HISTORY PINS PUBKEY --openssl ABSOLUTE_EXECUTABLE --scratch ABSOLUTE_PRIVATE_DIR");
        return Ok(());
    }
    require(args.len()==8&&args[0]=="verify"&&args[4]=="--openssl"&&args[6]=="--scratch",
      "usage: predator-verify-rust verify HISTORY PINS PUBKEY --openssl ABSOLUTE_EXECUTABLE --scratch ABSOLUTE_PRIVATE_DIR")?;
    let history=read_bounded(&PathBuf::from(&args[1]),coverage::MAX_BYTES)?;
    let pins=read_bounded(&PathBuf::from(&args[2]),8192)?;
    let key=read_bounded(&PathBuf::from(&args[3]),4096)?;
    let mut crypto=Crypto::open(PathBuf::from(&args[5]),PathBuf::from(&args[7]))?;
    let review=coverage::verify(&mut crypto,&history,&pins,&key)?;
    let report=canonical(&review);
    let digest=crypto.digest(report.as_bytes())?;
    eprintln!("{digest}");
    println!("{report}");
    Ok(())
}
fn main() {
    if let Err(e)=run() {eprintln!("REFUSED: {e}");std::process::exit(1);}
}

