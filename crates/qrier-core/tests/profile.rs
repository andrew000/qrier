//! Профіль через ядро: створення, відкриття за PIN, слоти duress і nuke, стирання; файл картки.

mod common;

use common::{NOW, POW, TempDir, TestRng};
use qrier_core::NodeParams;
use qrier_core::card;
use qrier_core::profile::{self, CoreError, Opened, Size};
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{NodeId, SlotKind, SlotParams};
use qrier_keystore::{FileStore, SecretStore, insecure_file};

const FILE_LEN: u64 = 4 * 1024 * 1024;
const FAST: SlotParams = SlotParams {
    mem_kib: MIN_MEM_KIB,
    iterations: 1,
    parallelism: 1,
};

struct Setup {
    temp: TempDir,
    rng: TestRng,
}

impl Setup {
    fn new(name: &str) -> Self {
        Self {
            temp: TempDir::new(name),
            rng: TestRng::new(name.as_bytes()),
        }
    }

    fn profile(&self) -> std::path::PathBuf {
        self.temp.path().join("profile")
    }

    fn secrets(&self) -> FileStore {
        insecure_file(&self.temp.path().join("secrets"))
    }

    fn create(&mut self, pin: &str) -> NodeId {
        let (path, secrets) = (self.profile(), self.secrets());
        profile::create(
            &path,
            &secrets,
            Size::Test(FILE_LEN),
            FAST,
            pin.as_bytes(),
            NOW,
            &mut self.rng,
        )
        .unwrap()
    }

    fn open(&mut self, pin: &str) -> Result<Opened, CoreError> {
        let (path, secrets) = (self.profile(), self.secrets());
        profile::open(
            &path,
            &secrets,
            pin.as_bytes(),
            FAST,
            NodeParams::new(POW),
            NOW,
            &mut self.rng,
        )
    }

    fn node_id(&mut self, pin: &str) -> NodeId {
        let opened = self.open(pin).unwrap();
        let id = opened.node.node_id();
        opened.node.into_store().close(NOW).unwrap();
        id
    }

    fn add_pin(&mut self, normal: &str, kind: SlotKind, pin: &str) -> Result<(), CoreError> {
        let (path, secrets) = (self.profile(), self.secrets());
        profile::add_pin(
            &path,
            &secrets,
            normal.as_bytes(),
            kind,
            pin.as_bytes(),
            &mut self.rng,
        )
    }
}

#[test]
fn created_profile_opens_with_its_pin_only() {
    let mut s = Setup::new("core profile");
    let id = s.create("111111");
    assert_eq!(s.node_id("111111"), id);
    assert!(matches!(s.open("222222"), Err(CoreError::WrongPin)));
    assert!(matches!(s.open("123"), Err(CoreError::ShortPin)));
    assert!(s.secrets().kind().is_insecure());
}

#[test]
fn duress_pin_opens_an_empty_decoy_and_leaves_the_real_profile() {
    let mut s = Setup::new("core duress");
    let real = s.create("111111");
    s.add_pin("111111", SlotKind::Duress, "999999").unwrap();
    let decoy = s.node_id("999999");
    assert_ne!(decoy, real, "decoy має власну ідентичність");
    assert_eq!(s.node_id("999999"), decoy, "і зберігає її між відкриттями");
    assert_eq!(s.node_id("111111"), real, "справжній профіль недоторканий");
    assert!(
        matches!(
            s.add_pin("999999", SlotKind::Nuke, "555555"),
            Err(CoreError::WrongPin)
        ),
        "PIN додає лише Normal"
    );
}

#[test]
fn nuke_pin_wipes_and_opens_a_fresh_profile_that_looks_normal() {
    let mut s = Setup::new("core nuke");
    let real = s.create("111111");
    s.add_pin("111111", SlotKind::Nuke, "000000").unwrap();
    let fresh = s.node_id("000000");
    assert_ne!(fresh, real);
    assert!(
        matches!(s.open("111111"), Err(CoreError::WrongPin)),
        "старий PIN більше нічого не відкриває"
    );
    assert_eq!(
        s.node_id("000000"),
        fresh,
        "новий профіль відкривається тим самим PIN як звичайний"
    );
}

#[test]
fn wipe_destroys_the_secrets_first_and_nothing_opens_after() {
    let mut s = Setup::new("core wipe");
    s.create("111111");
    let (path, secrets) = (s.profile(), s.secrets());
    profile::wipe(&path, &secrets, &mut s.rng).unwrap();
    assert!(!s.temp.path().join("secrets").exists());
    assert!(matches!(s.open("111111"), Err(CoreError::WrongPin)));
}

#[test]
fn card_file_round_trips_a_real_card() {
    let mut s = Setup::new("core card");
    s.create("111111");
    let opened = s.open("111111").unwrap();
    let card = opened.node.card(NOW + 86_400, &mut s.rng).unwrap();
    let file = card::encode(&card);
    assert_eq!(&file[..6], card::MAGIC);
    let back = card::decode(&file).unwrap();
    assert_eq!(back.to_bytes(), card.to_bytes());
    let mut damaged = file.clone();
    damaged.truncate(file.len() - 1);
    assert!(card::decode(&damaged).is_err());
    opened.node.into_store().close(NOW).unwrap();
}
