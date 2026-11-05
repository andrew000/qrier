use rusqlite::{Connection, params};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::Instant;

const PK: &str =
    "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";
const PK2: &str =
    "PRAGMA key = \"x'ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";
const MIB: u64 = 1024 * 1024;
const DIR: &str = "/spike-target/db2";

fn random(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut v).unwrap();
    v
}
fn one(c: &Connection, q: &str) -> String {
    c.query_row(q, [], |r| {
        Ok(match r.get_ref(0)? {
            rusqlite::types::ValueRef::Null => "NULL".to_string(),
            rusqlite::types::ValueRef::Integer(i) => i.to_string(),
            rusqlite::types::ValueRef::Real(f) => f.to_string(),
            rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).to_string(),
            rusqlite::types::ValueRef::Blob(b) => format!("blob{}", b.len()),
        })
    })
    .unwrap_or_else(|e| format!("ERR {e}"))
}
fn size(p: &str) -> u64 { fs::metadata(p).map(|m| m.len()).unwrap_or(0) }
fn clean(p: &str) { for s in ["", "-journal", "-wal", "-shm"] { let _ = fs::remove_file(format!("{p}{s}")); } }
fn side(p: &str) -> Vec<(String, u64)> {
    ["-journal", "-wal", "-shm"].iter().filter_map(|s| fs::metadata(format!("{p}{s}")).ok().map(|m| (s.to_string(), m.len()))).collect()
}
fn open(p: &str, mode: &str) -> Connection {
    let c = Connection::open(p).unwrap();
    c.execute_batch(PK).unwrap();
    c.execute_batch("PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE;").unwrap();
    c.query_row(&format!("PRAGMA journal_mode={mode}"), [], |_| Ok(())).unwrap();
    c
}
fn chi2(b: &[u8]) -> f64 {
    let mut h = [0u64; 256];
    for x in b { h[*x as usize] += 1; }
    let e = b.len() as f64 / 256.0;
    h.iter().map(|o| { let d = *o as f64 - e; d * d / e }).sum()
}

fn logs() {
    let c = Connection::open_in_memory().unwrap();
    println!(
        "versions: cipher {} provider {} {} sqlite {}",
        one(&c, "PRAGMA cipher_version"),
        one(&c, "PRAGMA cipher_provider"),
        one(&c, "PRAGMA cipher_provider_version"),
        one(&c, "SELECT sqlite_version()")
    );
    println!("defaults: cipher_log_level={} cipher_log={}", one(&c, "PRAGMA cipher_log_level"), one(&c, "PRAGMA cipher_log"));
    drop(c);
    let p = format!("{DIR}/log.db");
    clean(&p);
    { let c = open(&p, "DELETE"); c.execute_batch("CREATE TABLE t(x)").unwrap(); }
    for lvl in ["default", "NONE"] {
        let c = Connection::open(&p).unwrap();
        if lvl == "NONE" { println!("set: {}", one(&c, "PRAGMA cipher_log_level = NONE")); }
        c.execute_batch(PK2).unwrap();
        println!("level {lvl}: now {}; wrong key: {:?}", one(&c, "PRAGMA cipher_log_level"), c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)).map_err(|e| e.to_string()));
    }
    let c = Connection::open(&p).unwrap();
    println!("new connection level after NONE: {}", one(&c, "PRAGMA cipher_log_level"));
    println!("set before key: {}", one(&c, "PRAGMA cipher_memory_security = ON"));
    c.execute_batch(PK).unwrap();
    println!("memory security after key: {}; read {}", one(&c, "PRAGMA cipher_memory_security"), one(&c, "SELECT count(*) FROM sqlite_master"));
}

fn memsec() {
    for mem in ["OFF", "ON"] {
        let p = format!("{DIR}/mem.db");
        clean(&p);
        let c = Connection::open(&p).unwrap();
        c.execute_batch(&format!("PRAGMA cipher_memory_security={mem};")).unwrap();
        c.execute_batch(PK).unwrap();
        c.execute_batch("PRAGMA synchronous=OFF; PRAGMA cache_size=-512; CREATE TABLE b(id BLOB PRIMARY KEY, body BLOB) WITHOUT ROWID;").unwrap();
        let body = random(1024);
        let t = Instant::now();
        c.execute_batch("BEGIN").unwrap();
        for _ in 0..20000 { c.execute("INSERT INTO b VALUES (?1,?2)", params![random(32), &body]).unwrap(); }
        c.execute_batch("COMMIT").unwrap();
        let ins = t.elapsed();
        let t = Instant::now();
        for _ in 0..5 { let _ = one(&c, "SELECT count(*) FROM b WHERE length(body) > 0"); }
        println!("memory_security={mem}: insert 20000 no fsync {:?}, five full scans {:?}", ins, t.elapsed());
    }
}

fn walx(exe: &str) {
    for mode in ["DELETE", "WAL"] {
        let p = format!("{DIR}/wal-{mode}.db");
        clean(&p);
        let c = open(&p, mode);
        c.execute_batch("CREATE TABLE seen(id BLOB PRIMARY KEY, until INT) WITHOUT ROWID; CREATE TABLE b(id BLOB PRIMARY KEY, body BLOB) WITHOUT ROWID;").unwrap();
        println!("--- {mode} EXCLUSIVE, journal_mode={}, side while open {:?}", one(&c, "PRAGMA journal_mode"), side(&p));
        let body = random(1024);
        for batch in [1usize, 16, 64] {
            let n = 320 / batch.max(1) * batch;
            let t = Instant::now();
            let mut i = 0;
            while i < n {
                let tx = c.unchecked_transaction().unwrap();
                for _ in 0..batch {
                    let id = random(32);
                    tx.execute("INSERT INTO seen VALUES (?1, 1)", [&id]).unwrap();
                    tx.execute("INSERT INTO b VALUES (?1, ?2)", params![&id, &body]).unwrap();
                }
                tx.commit().unwrap();
                i += batch;
            }
            println!("batch {batch}: {:.0} bundles/s", n as f64 / t.elapsed().as_secs_f64());
        }
        println!("side while open {:?}", side(&p));
        // Повний файл: межа сторінок і видалення.
        let cap: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        c.execute_batch(&format!("PRAGMA max_page_count={};", cap + 64)).unwrap();
        let mut n = 0;
        let e = loop { match c.execute("INSERT INTO b VALUES (?1, randomblob(4000))", [random(32)]) { Ok(_) => n += 1, Err(e) => break e.to_string() } };
        let d = c.execute("DELETE FROM b WHERE id IN (SELECT id FROM b LIMIT 8)", []).map_err(|e| e.to_string());
        println!("full after {n}: {e}; delete: {d:?}; insert: {:?}; integrity {}", c.execute("INSERT INTO b VALUES (?1, randomblob(4000))", [random(32)]).map_err(|e| e.to_string()), one(&c, "PRAGMA integrity_check"));
        // Падіння всередині транзакції і після коміту.
        drop(c);
        println!("side after close {:?}", side(&p));
        let st = std::process::Command::new(exe).args(["crash", &p, mode]).status().unwrap();
        println!("crash exit {:?}, side {:?}", st.code(), side(&p));
        let c = open(&p, mode);
        println!("reopen: committed row present {}, uncommitted row present {}, integrity {}", one(&c, "SELECT count(*) FROM seen WHERE until=7"), one(&c, "SELECT count(*) FROM seen WHERE until=8"), one(&c, "PRAGMA integrity_check"));
        drop(c);
        println!("side after recovery close {:?}", side(&p));
    }
}
fn crash(p: &str, mode: &str) {
    let c = open(p, mode);
    c.execute("INSERT INTO seen VALUES (?1, 7)", [random(32)]).unwrap();
    c.execute_batch("PRAGMA cache_size=100; BEGIN;").unwrap();
    c.execute("INSERT INTO seen VALUES (?1, 8)", [random(32)]).unwrap();
    c.execute("INSERT INTO b VALUES (?1, randomblob(3000000))", [random(32)]).unwrap();
    std::process::abort();
}

fn format_b() {
    // Спочатку файл із випадкових байтів, база з'являється пізніше на його початку.
    let tmp = format!("{DIR}/head.db");
    let b = format!("{DIR}/b.bin");
    clean(&tmp); clean(&b);
    fs::write(&b, random((64 * MIB) as usize)).unwrap();
    let before = chi2(&fs::read(&b).unwrap());
    { let c = open(&tmp, "DELETE"); c.execute_batch("CREATE TABLE t(x BLOB); CREATE INDEX i ON t(x);").unwrap(); }
    let head = fs::read(&tmp).unwrap();
    println!("head {} bytes", head.len());
    let t = Instant::now();
    let mut f = OpenOptions::new().write(true).open(&b).unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(&head).unwrap();
    f.sync_all().unwrap();
    drop(f);
    println!("head overwrite + fsync {:?}, file {}", t.elapsed(), size(&b));
    let c = open(&b, "WAL");
    println!("open: pages {} integrity {}", one(&c, "PRAGMA page_count"), one(&c, "PRAGMA integrity_check"));
    c.execute_batch("BEGIN").unwrap();
    for _ in 0..2000 { c.execute("INSERT INTO t VALUES (randomblob(4000))", []).unwrap(); }
    c.execute_batch("COMMIT").unwrap();
    c.execute_batch("DELETE FROM t WHERE rowid % 2 = 0;").unwrap();
    println!("after 2000 rows and 1000 deletes: pages {} freelist {} file {} integrity {}", one(&c, "PRAGMA page_count"), one(&c, "PRAGMA freelist_count"), size(&b), one(&c, "PRAGMA integrity_check"));
    drop(c);
    println!("after close file {} side {:?}", size(&b), side(&b));
    let bytes = fs::read(&b).unwrap();
    let used = 2000 * 4096usize * 2;
    println!("chi2 (255 dof; 99.9% band about 185..338): random {:.0}; db region {:.0}; tail {:.0}; whole {:.0}", before, chi2(&bytes[..used.min(bytes.len())]), chi2(&bytes[used.min(bytes.len())..]), chi2(&bytes));
    // Байт за зміщенням у сторінці: чи є сталі позиції.
    let pages = used / 4096;
    let mut worst = (0usize, 0f64);
    for off in 0..4096 {
        let col: Vec<u8> = (0..pages).map(|p| bytes[p * 4096 + off]).collect();
        let x = chi2(&col);
        if x > worst.1 { worst = (off, x); }
    }
    println!("per page-offset chi2 over {pages} pages: worst offset {} = {:.0}", worst.0, worst.1);
    let c = Connection::open(&b).unwrap();
    c.execute_batch(PK2).unwrap();
    println!("wrong key on it: {}", one(&c, "SELECT count(*) FROM sqlite_master"));
}

// Спроба чужим ключем на файлі з гарячим журналом чи WAL: чи псує вона дані.
fn wrongkey(exe: &str) {
    for mode in ["DELETE", "WAL"] {
        let p = format!("{DIR}/wk-{mode}.db");
        clean(&p);
        {
            let c = open(&p, mode);
            c.execute_batch("CREATE TABLE seen(id BLOB PRIMARY KEY, until INT) WITHOUT ROWID; CREATE TABLE b(id BLOB PRIMARY KEY, body BLOB) WITHOUT ROWID;").unwrap();
        }
        let st = std::process::Command::new(exe).args(["crash", &p, mode]).status().unwrap();
        let before = (fs::read(&p).unwrap(), side(&p));
        println!("--- {mode}: crash {:?}, side {:?}", st.code(), before.1);
        for flags in ["rw", "ro"] {
            let c = if flags == "rw" { Connection::open(&p).unwrap() } else { Connection::open_with_flags(&p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap() };
            c.execute_batch("PRAGMA cipher_log_level=NONE;").unwrap();
            c.execute_batch(PK2).unwrap();
            println!("wrong key {flags}: {}", one(&c, "SELECT count(*) FROM sqlite_master"));
            drop(c);
            println!("after wrong key {flags}: main unchanged {}, side {:?}", before.0 == fs::read(&p).unwrap(), side(&p));
        }
        let c = open(&p, mode);
        println!("right key: committed {}, uncommitted {}, integrity {}", one(&c, "SELECT count(*) FROM seen WHERE until=7"), one(&c, "SELECT count(*) FROM seen WHERE until=8"), one(&c, "PRAGMA integrity_check"));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    fs::create_dir_all(DIR).unwrap();
    match a[1].as_str() {
        "wrongkey" => wrongkey(&a[0]),
        "logs" => logs(),
        "memsec" => memsec(),
        "walx" => walx(&a[0]),
        "crash" => crash(&a[2], &a[3]),
        "format" => format_b(),
        _ => panic!(),
    }
}
