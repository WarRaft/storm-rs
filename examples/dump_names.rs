//! Each named file of an archive and the MD5 of what it reads as (or the
//! error): `dump_names <archive> <names file>`, a name per line; for
//! comparing readers.
use md5::{Digest, Md5};
use storm_rs::MpqArchive;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let a = match MpqArchive::open(&args[1]) {
        Ok(a) => a,
        Err(e) => {
            println!("OPEN-ERROR\t{e}");
            return;
        }
    };
    let names = std::fs::read_to_string(&args[2]).unwrap_or_default();
    for n in names.lines().filter(|l| !l.is_empty()) {
        match a.read_file(n) {
            Ok(d) => {
                let h = Md5::digest(&d);
                println!("{n}\t{}", h.iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            Err(e) => println!("{n}\tERR {e}"),
        }
    }
}
