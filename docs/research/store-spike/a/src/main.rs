// Спайк поза репозиторієм: факти про SQLCipher для docs/plan-store.md.
use rusqlite::{Connection, OpenFlags, params};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::time::{Instant, SystemTime};

const PK: &str =
    "PRAGMA key = \"x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";
const PK2: &str =
    "PRAGMA key = \"x'ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'\";";
const MIB: u64 = 1024 * 1024;

fn random(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut v).unwrap();
    v
}
fn open(p: &str) -> Connection {
    let c = Connection::open(p).unwrap();
    c.execute_batch(PK).unwrap();
    c.execute_batch("PRAGMA secure_delete=ON; PRAGMA temp_store=MEMORY;").unwrap();
    c
}
fn one(c: &Connection, q: &str) -> String {
    c.query_row(q, [], |r| {
        let v = r.get_ref(0)?;
        Ok(match v {
            rusqlite::types::ValueRef::Null => "NULL".to_string(),
            rusqlite::types::ValueRef::Integer(i) => i.to_string(),
            rusqlite::types::ValueRef::Real(f) => f.to_string(),
            rusqlite::types::ValueRef::Text(t) => String::from_utf8_lossy(t).to_string(),
            rusqlite::types::ValueRef::Blob(b) => format!("blob{}", b.len()),
        })
    })
    .unwrap_or_else(|e| format!("ERR {e}"))
}
fn size(p: &str) -> u64 {
    fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}
fn clean(p: &str) {
    for s in ["", "-journal", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{p}{s}"));
    }
}
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn info(dir: &str) {
    let p = format!("{dir}/info.db");
    clean(&p);
    let c = open(&p);
    c.execute_batch("CREATE TABLE t(x);").unwrap();
    for q in [
        "PRAGMA cipher_version", "PRAGMA cipher_provider", "PRAGMA cipher_provider_version",
        "SELECT sqlite_version()", "PRAGMA secure_delete", "PRAGMA cipher_memory_security",
        "PRAGMA cipher_page_size", "PRAGMA page_size", "PRAGMA kdf_iter", "PRAGMA cipher_hmac_algorithm",
        "PRAGMA cipher_kdf_algorithm", "PRAGMA cipher_use_hmac", "PRAGMA cipher_plaintext_header_size",
        "PRAGMA journal_mode", "PRAGMA synchronous", "PRAGMA auto_vacuum", "PRAGMA temp_store",
    ] {
        println!("{q} = {}", one(&c, q));
    }
    let mut st = c.prepare("PRAGMA compile_options").unwrap();
    let opts: Vec<String> = st.query_map([], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect();
    println!("compile_options = {}", opts.join(" "));
    drop(st);
    drop(c);
    let b = fs::read(&p).unwrap();
    println!("file {} bytes, head {:02x?}, 'SQLite format' present: {}", b.len(), &b[..24],
        b.windows(13).any(|w| w == b"SQLite format"));

    // Спроба чужим ключем і випадковий файл: час і незмінність файлу.
    let before = fs::read(&p).unwrap();
    let mt0 = fs::metadata(&p).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let t = Instant::now();
    let c = Connection::open(&p).unwrap();
    c.execute_batch(PK2).unwrap();
    let r = c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0));
    println!("wrong key: {:?} in {:?}", r.map_err(|e| e.to_string()), t.elapsed());
    drop(c);
    println!("wrong key left file unchanged: {}, mtime unchanged: {}, side files: {}",
        before == fs::read(&p).unwrap(), mt0 == fs::metadata(&p).unwrap().modified().unwrap(),
        fs::metadata(format!("{p}-journal")).is_ok());

    let q = format!("{dir}/rand.db");
    clean(&q);
    fs::write(&q, random(1024 * 1024)).unwrap();
    let before = fs::read(&q).unwrap();
    let c = Connection::open_with_flags(&q, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.execute_batch(PK).unwrap();
    let r = c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0));
    println!("random file + key: {:?}; unchanged: {}", r.map_err(|e| e.to_string()), before == fs::read(&q).unwrap());

    // Журнал після коміту: чи є плейнтекстовий заголовок на диску під час транзакції.
    let c = open(&p);
    c.execute_batch("BEGIN; INSERT INTO t VALUES (1);").unwrap();
    c.execute_batch("PRAGMA cache_spill=1;").ok();
    c.execute_batch("INSERT INTO t VALUES (randomblob(8000000));").unwrap();
    let j = fs::read(format!("{p}-journal")).unwrap_or_default();
    println!("journal during tx: {} bytes, head {:02x?}", j.len(), &j[..j.len().min(12)]);
    c.execute_batch("ROLLBACK;").unwrap();
}

fn prealloc(dir: &str, mib: u64) {
    let pages = mib * MIB / 4096;
    for sd in ["ON", "OFF"] {
        let p = format!("{dir}/pre.db");
        clean(&p);
        let t = Instant::now();
        let c = Connection::open(&p).unwrap();
        c.execute_batch(PK).unwrap();
        c.execute_batch(&format!("PRAGMA secure_delete={sd}; PRAGMA auto_vacuum=NONE; CREATE TABLE f(x BLOB);")).unwrap();
        c.execute_batch("BEGIN").unwrap();
        loop {
            c.execute("INSERT INTO f VALUES (zeroblob(1048576))", []).unwrap();
            let n: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
            if n as u64 >= pages { break; }
        }
        c.execute_batch("DROP TABLE f; COMMIT;").unwrap();
        println!("freelist prealloc secure_delete={sd}: {} MiB in {:?}; file {} pages {} freelist {}",
            mib, t.elapsed(), size(&p), one(&c, "PRAGMA page_count"), one(&c, "PRAGMA freelist_count"));
    }
    // Фільтр у вільному списку: квота max_page_count, SQLITE_FULL, видалення за повного файлу.
    let p = format!("{dir}/pre.db");
    let c = open(&p);
    let cap = one(&c, "PRAGMA page_count");
    c.execute_batch(&format!("PRAGMA max_page_count={cap}; CREATE TABLE b(x BLOB);")).unwrap();
    let mut n = 0u64;
    let err = loop {
        match c.execute("INSERT INTO b VALUES (randomblob(65536))", []) {
            Ok(_) => n += 1,
            Err(e) => break e.to_string(),
        }
    };
    println!("filled {n} rows of 64 KiB; error: {err}; file {}", size(&p));
    let d = c.execute("DELETE FROM b WHERE rowid IN (SELECT rowid FROM b LIMIT 100)", []);
    println!("delete in a full file: {:?}; insert after: {:?}; file {}; integrity {}",
        d.map_err(|e| e.to_string()),
        c.execute("INSERT INTO b VALUES (randomblob(65536))", []).map_err(|e| e.to_string()),
        size(&p), one(&c, "PRAGMA integrity_check"));
    // Випадковий хвіст: швидкість.
    let t = Instant::now();
    let q = format!("{dir}/tail.bin");
    let mut f = fs::File::create(&q).unwrap();
    let chunk = random(MIB as usize);
    let mut buf = chunk.clone();
    for i in 0..mib {
        // Лише оцінка запису; для плану рахується окремо вартість ChaCha у бенчмарку.
        buf[0] = i as u8;
        f.write_all(&buf).unwrap();
    }
    f.sync_all().unwrap();
    println!("raw {} MiB write + fsync: {:?}", mib, t.elapsed());
    fs::remove_file(&q).unwrap();
}

fn pad_to(p: &str, target: u64) {
    let cur = size(p);
    assert!(cur <= target);
    let mut f = OpenOptions::new().append(true).open(p).unwrap();
    f.write_all(&random((target - cur) as usize)).unwrap();
    f.sync_all().unwrap();
}

fn tail(dir: &str, exe: &str) {
    for mode in ["DELETE", "TRUNCATE", "WAL"] {
        let p = format!("{dir}/tail-{mode}.db");
        clean(&p);
        let target = 32 * MIB;
        {
            let c = open(&p);
            c.query_row(&format!("PRAGMA journal_mode={mode}"), [], |_| Ok(())).unwrap();
            c.execute_batch("CREATE TABLE t(x BLOB); INSERT INTO t VALUES (randomblob(1000));").unwrap();
        }
        println!("--- {mode}: created {}", size(&p));
        pad_to(&p, target);
        let c = open(&p);
        println!("open with tail: pages {} integrity {}", one(&c, "PRAGMA page_count"), one(&c, "PRAGMA integrity_check"));
        c.execute("INSERT INTO t VALUES (randomblob(4000000))", []).unwrap();
        println!("after grow+commit: file {} (tail kept: {}) pages {} integrity {}", size(&p), size(&p) == target, one(&c, "PRAGMA page_count"), one(&c, "PRAGMA integrity_check"));
        c.execute_batch("DELETE FROM t WHERE rowid=1;").unwrap();
        println!("after delete: file {} (tail kept: {})", size(&p), size(&p) == target);
        c.execute_batch("BEGIN; INSERT INTO t VALUES (randomblob(10000000)); ROLLBACK;").unwrap();
        println!("after large ROLLBACK: file {} (tail kept: {}) integrity {}", size(&p), size(&p) == target, one(&c, "PRAGMA integrity_check"));
        drop(c);
        println!("after close: file {} (tail kept: {}) side: {:?}", size(&p), size(&p) == target, side(&p));
        if size(&p) < target { pad_to(&p, target); }

        // Падіння посеред транзакції з вивантаженням кешу на диск.
        let st = std::process::Command::new(exe).args(["crash", &p, mode]).status().unwrap();
        println!("child crashed: {:?}; on disk: file {} side {:?}", st.code(), size(&p), side(&p));
        if let Ok(j) = fs::read(format!("{p}-journal")) { println!("hot journal head {:02x?}", &j[..j.len().min(12)]); }
        let c = open(&p);
        println!("reopen: integrity {} rows {} file {} side {:?}", one(&c, "PRAGMA integrity_check"), one(&c, "SELECT count(*) FROM t"), size(&p), side(&p));
        drop(c);
        println!("after recovery close: file {} (tail kept: {}) side {:?}", size(&p), size(&p) == target, side(&p));
        if size(&p) < target { pad_to(&p, target); }
        let c = open(&p);
        println!("re-padded: integrity {}", one(&c, "PRAGMA integrity_check"));
        // Зростання за межу хвоста: файл виростає лише зверх.
        c.execute("INSERT INTO t VALUES (randomblob(40000000))", []).unwrap();
        println!("over the tail: file {} integrity {}", size(&p), one(&c, "PRAGMA integrity_check"));
    }
}
fn side(p: &str) -> Vec<(String, u64)> {
    ["-journal", "-wal", "-shm"].iter().filter_map(|s| fs::metadata(format!("{p}{s}")).ok().map(|m| (s.to_string(), m.len()))).collect()
}
fn crash(p: &str, mode: &str) {
    let c = open(p);
    c.query_row(&format!("PRAGMA journal_mode={mode}"), [], |_| Ok(())).unwrap();
    c.execute_batch("PRAGMA cache_size=100;").unwrap();
    c.execute_batch("BEGIN; INSERT INTO t VALUES (randomblob(10000000)); DELETE FROM t WHERE rowid=2;").unwrap();
    std::process::abort();
}

fn speed(dir: &str) {
    let body = random(1024);
    let n = 500;
    for (mode, sync, mem) in [
        ("DELETE", "FULL", "OFF"), ("DELETE", "EXTRA", "OFF"), ("TRUNCATE", "FULL", "OFF"), ("PERSIST", "FULL", "OFF"),
        ("WAL", "FULL", "OFF"), ("WAL", "NORMAL", "OFF"), ("DELETE", "FULL", "ON"),
    ] {
        let p = format!("{dir}/speed.db");
        clean(&p);
        let c = Connection::open(&p).unwrap();
        c.execute_batch(PK).unwrap();
        c.execute_batch(&format!("PRAGMA cipher_memory_security={mem};")).unwrap();
        c.query_row(&format!("PRAGMA journal_mode={mode}"), [], |_| Ok(())).unwrap();
        c.execute_batch(&format!("PRAGMA synchronous={sync}; PRAGMA secure_delete=ON; PRAGMA locking_mode=EXCLUSIVE;
            CREATE TABLE seen(id BLOB PRIMARY KEY, until INT) WITHOUT ROWID;
            CREATE TABLE b(id BLOB PRIMARY KEY, body BLOB) WITHOUT ROWID;")).unwrap();
        let t = Instant::now();
        for i in 0..n {
            let id = random(32);
            let tx = c.unchecked_transaction().unwrap();
            tx.execute("INSERT INTO seen VALUES (?1, ?2)", params![&id, i]).unwrap();
            tx.execute("INSERT INTO b VALUES (?1, ?2)", params![&id, &body]).unwrap();
            tx.commit().unwrap();
        }
        let e = t.elapsed().as_secs_f64();
        println!("{mode}/{sync} mem_security={mem}: {:.0} tx/s (1 KiB, 2 rows, {n} tx)", n as f64 / e);
    }
    // secure_delete: вартість видалення 64 KiB.
    for sd in ["ON", "OFF", "FAST"] {
        let p = format!("{dir}/speed.db");
        clean(&p);
        let c = Connection::open(&p).unwrap();
        c.execute_batch(PK).unwrap();
        c.execute_batch(&format!("PRAGMA secure_delete={sd}; PRAGMA synchronous=FULL; CREATE TABLE b(x BLOB);")).unwrap();
        c.execute_batch("BEGIN").unwrap();
        for _ in 0..500 { c.execute("INSERT INTO b VALUES (randomblob(65536))", []).unwrap(); }
        c.execute_batch("COMMIT").unwrap();
        let t = Instant::now();
        for i in 1..=200 { c.execute("DELETE FROM b WHERE rowid=?1", [i]).unwrap(); }
        println!("delete 64 KiB secure_delete={sd}: {:.2} ms each", t.elapsed().as_secs_f64() * 1000.0 / 200.0);
    }
    // Чи затирає secure_delete дані в файлі видимо: те саме на незашифрованій базі.
    let q = format!("{dir}/plain.db");
    clean(&q);
    let c = Connection::open(&q).unwrap();
    println!("plain default secure_delete = {}", one(&c, "PRAGMA secure_delete"));
}

fn fill(c: &Connection, n: usize, inline: bool) {
    let mut s: u64 = 0x1234_5678;
    let mut rnd = move || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
    let bodies: Vec<Vec<u8>> = [1024usize, 4096, 16384, 65536].iter().map(|l| random(*l)).collect();
    c.execute_batch("BEGIN").unwrap();
    for _ in 0..n {
        let r = rnd() % 100;
        let k = if r < 70 { 0 } else if r < 90 { 1 } else if r < 98 { 2 } else { 3 };
        let id = random(32);
        let tag = random(16);
        let commit = random(16);
        let created = 1_790_000_000 + (rnd() % 720) as i64 * 3600;
        let prio = (rnd() % 4) as i64;
        let copies = (rnd() % 9) as i64;
        let first = created + (rnd() % 3600) as i64;
        if inline {
            c.execute("INSERT INTO b(id,dest_tag,ack_commit,created_at,first_seen,expires_at,priority,copies_left,size,body) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![&id,&tag,&commit,created,first,first+604800,prio,copies,bodies[k].len() as i64,&bodies[k]]).unwrap();
        } else {
            c.execute("INSERT INTO b(id,dest_tag,ack_commit,created_at,first_seen,expires_at,priority,copies_left,size) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![&id,&tag,&commit,created,first,first+604800,prio,copies,bodies[k].len() as i64]).unwrap();
            let rid = c.last_insert_rowid();
            c.execute("INSERT INTO bb(rowid,body) VALUES (?1,?2)", params![rid,&bodies[k]]).unwrap();
        }
    }
    c.execute_batch("COMMIT").unwrap();
}

fn recon(dir: &str, n: usize) {
    for inline in [true, false] {
        let p = format!("{dir}/recon.db");
        clean(&p);
        let c = open(&p);
        c.execute_batch("PRAGMA synchronous=FULL;").unwrap();
        c.execute_batch(if inline { "CREATE TABLE b(rid INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, dest_tag BLOB, ack_commit BLOB, created_at INT, first_seen INT, expires_at INT, priority INT, copies_left INT, size INT, body BLOB);" }
            else { "CREATE TABLE b(rid INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, dest_tag BLOB, ack_commit BLOB, created_at INT, first_seen INT, expires_at INT, priority INT, copies_left INT, size INT); CREATE TABLE bb(rowid INTEGER PRIMARY KEY, body BLOB);" }).unwrap();
        c.execute_batch("CREATE INDEX i_recon ON b(created_at, id);
            CREATE INDEX i_tag ON b(dest_tag, priority, id);
            CREATE INDEX i_commit ON b(ack_commit);
            CREATE INDEX i_exp ON b(expires_at);
            CREATE INDEX i_evict ON b(priority DESC, copies_left ASC, size DESC, first_seen ASC);").unwrap();
        let t = Instant::now();
        fill(&c, n, inline);
        println!("--- inline_body={inline}: insert {n} in one tx {:?}, file {} MiB", t.elapsed(), size(&p) / MIB);
        drop(c);
        let mut scan_cold = vec![];
        let mut scan_warm = vec![];
        let mut tags = vec![];
        for _ in 0..7 {
            let c = open(&p);
            let t = Instant::now();
            let mut st = c.prepare_cached("SELECT created_at, id FROM b ORDER BY created_at, id").unwrap();
            let mut rows = st.query([]).unwrap();
            let mut h = 0u64;
            while let Some(r) = rows.next().unwrap() { let a: i64 = r.get(0).unwrap(); let id = r.get_ref(1).unwrap().as_blob().unwrap(); h = h.wrapping_add(a as u64 + id[0] as u64); }
            scan_cold.push(t.elapsed().as_secs_f64() * 1000.0);
            drop(rows);
            let t = Instant::now();
            let mut rows = st.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() { let a: i64 = r.get(0).unwrap(); let id = r.get_ref(1).unwrap().as_blob().unwrap(); h = h.wrapping_add(a as u64 + id[0] as u64); }
            scan_warm.push(t.elapsed().as_secs_f64() * 1000.0);
            drop(rows);
            let t = Instant::now();
            let mut st2 = c.prepare_cached("SELECT dest_tag, priority, id FROM b ORDER BY priority, dest_tag").unwrap();
            let mut rows = st2.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() { let id = r.get_ref(2).unwrap().as_blob().unwrap(); h = h.wrapping_add(id[0] as u64); }
            tags.push(t.elapsed().as_secs_f64() * 1000.0);
            assert!(h > 0);
        }
        println!("sorted (created_at,id) scan: cold(open incl. key) {:.1} ms, warm {:.1} ms; plain dest_tag scan {:.1} ms (median of 7)", median(scan_cold), median(scan_warm), median(tags));
        let c = open(&p);
        c.execute_batch("PRAGMA synchronous=FULL;").unwrap();
        let plan: String = c.query_row("EXPLAIN QUERY PLAN SELECT created_at, id FROM b ORDER BY created_at, id", [], |r| r.get(3)).unwrap();
        let plan2: String = c.query_row("EXPLAIN QUERY PLAN SELECT dest_tag, priority, id FROM b", [], |r| r.get(3)).unwrap();
        let plan3: String = c.query_row("EXPLAIN QUERY PLAN SELECT rid FROM b ORDER BY priority DESC, copies_left ASC, size DESC, first_seen ASC LIMIT 1", [], |r| r.get(3)).unwrap();
        println!("plans: {plan} | {plan2} | {plan3}");
        let t = Instant::now();
        for _ in 0..200 { let _: i64 = c.query_row("SELECT rid FROM b ORDER BY priority DESC, copies_left ASC, size DESC, first_seen ASC LIMIT 1", [], |r| r.get(0)).unwrap(); }
        println!("eviction pick: {:.3} ms each", t.elapsed().as_secs_f64() * 1000.0 / 200.0);
        // Оновлення copies_left: окремий рядок із тілом 64 KiB порівняно з 1 KiB.
        for cls in [1024i64, 65536] {
            let rids: Vec<i64> = { let mut st = c.prepare(&format!("SELECT rid FROM b WHERE size={cls} LIMIT 100")).unwrap(); st.query_map([], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect() };
            let t = Instant::now();
            for r in &rids { c.execute("UPDATE b SET copies_left=copies_left/2 WHERE rid=?1", [r]).unwrap(); }
            println!("update copies_left, size {cls}, FULL sync: {:.2} ms each ({} rows)", t.elapsed().as_secs_f64() * 1000.0 / rids.len() as f64, rids.len());
        }
        let t = Instant::now();
        for _ in 0..200 { let _ = c.query_row("SELECT rid FROM b WHERE ack_commit=?1", [random(16)], |r| r.get::<_, i64>(0)); }
        println!("ack_commit lookup miss: {:.3} ms each", t.elapsed().as_secs_f64() * 1000.0 / 200.0);
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = "/spike-target/db";
    fs::create_dir_all(dir).unwrap();
    println!("# {} at {:?}", a[1], SystemTime::now());
    match a[1].as_str() {
        "info" => info(dir),
        "prealloc" => prealloc(dir, a[2].parse().unwrap()),
        "tail" => tail(dir, &a[0]),
        "crash" => crash(&a[2], &a[3]),
        "speed" => speed(dir),
        "recon" => recon(dir, a[2].parse().unwrap()),
        _ => panic!(),
    }
}
