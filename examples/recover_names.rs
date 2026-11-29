//! A map's files' names found (`archive::names`): how many blocks, how
//! many named, how many left, how long. `recover_names <listfile> <map>...`
use storm_rs::MpqArchive;
use storm_rs::archive::names::recover;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dictionary: Vec<String> = std::fs::read_to_string(&args[1]).unwrap_or_default().lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    for map in &args[2..] {
        let Ok(a) = MpqArchive::open(map) else {
            println!("{map}: not opened");
            continue;
        };
        let t = std::time::Instant::now();
        let mut r = recover(&a, &dictionary);
        if std::env::var("DEEP").is_ok() {
            let t = std::time::Instant::now();
            let more = storm_rs::archive::names::deep(&a, &r.names);
            eprintln!("deep: +{} in {:.1}s {:?}", more.len(), t.elapsed().as_secs_f32(), more.keys().take(5).collect::<Vec<_>>());
            let blocks: std::collections::HashSet<u32> = more.values().copied().collect();
            r.unnamed.retain(|b| !blocks.contains(b));
            r.names.extend(more);
        }
        let blocks = a.pointed_blocks().len();
        let named = r.names.values().collect::<std::collections::HashSet<_>>().len();
        if std::env::var("NAMES").is_ok() {
            for (n, b) in &r.names {
                println!("{b}\t{n}");
            }
        }
        println!("{:<45} blocks {blocks:5}  named {named:5}  left {:4}  {:.1}s", map.rsplit('/').next().unwrap(), r.unnamed.len(), t.elapsed().as_secs_f32());
    }
}
