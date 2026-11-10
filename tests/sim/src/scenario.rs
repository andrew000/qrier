//! Сценарій прогону з файла TOML. Усі параметри задає файл: ключ, якого бракує, і ключ, якого
//! симулятор не знає, є помилкою. Сталих значень параметрів у коді симулятора немає.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use qrier_core::NodeParams;
use qrier_crypto::{PowParams, SessionConfig};
use qrier_router::{Gc, Prophet, Strategy, Suspicion};
use qrier_store::Limits;
use toml_edit::{DocumentMut, Item, Table};

/// Помилка сценарію: що саме не так і де.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioError(pub String);

impl fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScenarioError {}

fn error(message: impl Into<String>) -> ScenarioError {
    ScenarioError(message.into())
}

/// Параметри прогону.
#[derive(Clone, Debug, PartialEq)]
pub struct Run {
    /// Назва сценарію: каталог результатів.
    pub name: String,
    /// Зерна; кожне дає окремий прогін.
    pub seeds: Vec<u64>,
    /// Скільки зерен іде одночасно, кожне у своєму дочірньому процесі; за 1 — по черзі в самому
    /// процесі. Межа — пам'ять для профілів: кожне зерно тримає `nodes × 2 × profile_file_bytes` у
    /// `profiles_dir`. Результат від цього не залежить (V5), а виміряний час зустрічі за кількох
    /// процесів включає їхню конкуренцію за процесор.
    pub workers: usize,
    /// Тривалість, секунди.
    pub duration_s: u64,
    /// Крок мобільності, секунди. Контакт, коротший за крок, не видно.
    pub step_s: u64,
    /// Час Unix початку прогону.
    pub start_unix: u64,
    /// Каталог профілів. Профілі не мають лежати на томі хоста: `fsync` там змінює виміряний час.
    pub profiles_dir: PathBuf,
    /// Розмір кожного з двох файлів профілю, байти.
    pub profile_file_bytes: u64,
    /// Межа проходів обміну за одну зустріч: зустріч, що не зупиняється, є помилкою.
    pub max_meeting_steps: u32,
    /// V6: `check_invariants` обох сховищ після кожної зустрічі. Дорого, тому вмикається сценарієм.
    pub check_invariants: bool,
    /// Як часто вузол викликає очищення, секунди; чи воно потрібне, вирішує `gc_due`.
    pub maintain_every_s: u64,
    /// Строк дії контактних карток від початку прогону, секунди.
    pub card_valid_s: u64,
    /// Які bundle веде журнал копій (рішення власника РС9 (г)).
    pub journal: Journal,
}

/// Обсяг журналу копій.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journal {
    /// Усі bundle: V2 для всієї мережі, ланцюги кур'єрів усіх повідомлень.
    All,
    /// Лише bundle повідомлень критерію: ланцюги кур'єрів і копії критерію, V2 лише для них.
    Criterion,
}

/// Район.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Area {
    /// Сторона квадрата, метри.
    pub side_m: f64,
}

/// Random waypoint.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rwp {
    /// Найменша швидкість, м/с; має бути більшою за нуль.
    pub speed_min: f64,
    /// Найбільша швидкість, м/с.
    pub speed_max: f64,
    /// Найменша пауза, секунди.
    pub pause_min: f64,
    /// Найбільша пауза, секунди.
    pub pause_max: f64,
}

/// Спрощена модель «дім/робота».
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Workday {
    /// Рух усередині кластера й переїзди.
    pub walk: Rwp,
    /// Кількість домашніх кластерів.
    pub home_clusters: usize,
    /// Кількість робочих кластерів.
    pub work_clusters: usize,
    /// Радіус кластера, метри.
    pub cluster_radius_m: f64,
    /// Початок роботи від півночі, секунди.
    pub work_start_s: u64,
    /// Кінець роботи від півночі, секунди.
    pub work_end_s: u64,
    /// Найбільше відхилення розкладу в кожен бік, секунди.
    pub schedule_jitter_s: u64,
    /// Імовірність вечірньої поїздки.
    pub evening_probability: f64,
    /// Найменша тривалість вечірньої поїздки, секунди.
    pub evening_min_s: u64,
    /// Найбільша тривалість вечірньої поїздки, секунди.
    pub evening_max_s: u64,
    /// Найменша пауза в кластері (дім, робота, вечір), секунди: люди здебільшого стоять (РС9 (а)).
    pub cluster_pause_min_s: f64,
    /// Найбільша пауза в кластері, секунди.
    pub cluster_pause_max_s: f64,
}

/// Заданий слід: контакти й пари критерію з файла, без мобільності. Для перевірок із відомою
/// топологією (V4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    /// Контакти `[a, b, початок, кінець]`, секунди від початку прогону.
    pub contacts: Vec<[u64; 4]>,
    /// Пари критерію `[джерело, адресат]`.
    pub pairs: Vec<(u32, u32)>,
}

/// Модель мобільності.
#[derive(Clone, Debug, PartialEq)]
pub enum Mobility {
    /// Random waypoint на всьому районі зі стаціонарного початку.
    Rwp(Rwp),
    /// Кластери «дім/робота».
    Workday(Workday),
    /// Заданий слід.
    Script(Script),
}

/// Радіо: контакт є диском радіуса `range_m` і сталою швидкістю.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Radio {
    /// Радіус контакту, метри.
    pub range_m: f64,
    /// Швидкість BLE обома напрямками разом, байти за секунду.
    pub low_bytes_per_s: u64,
    /// MTU кадрів BLE.
    pub mtu: u16,
    /// Скільки байтів за контакт повідомляється сесії: справжньої тривалості вузол не знає.
    pub contact_bytes_hint: u32,
    /// Як часто два вузли в тривалому контакті зустрічаються знову, секунди.
    pub remeet_every_s: u64,
    /// Контакт триває, поки пара не розійдеться за радіус довше за цей час, секунди (РС9 (а)).
    pub hysteresis_s: u64,
}

/// Граф контактів і трафік.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Traffic {
    /// Контактів на вузол.
    pub contacts_per_node: usize,
    /// Частка контактів із того самого кластера.
    pub in_cluster_share: f64,
    /// Фонових повідомлень на вузол за добу, процес Пуассона.
    pub messages_per_node_per_day: f64,
    /// Імовірність відповіді на доставлене фонове повідомлення.
    pub reply_probability: f64,
    /// Частка перших повідомлень із повною ідентичністю.
    pub full_identity_share: f64,
    /// Найменший текст, байти.
    pub body_min_bytes: usize,
    /// Найбільший текст, байти.
    pub body_max_bytes: usize,
    /// Повідомлень критерію на зерно.
    pub criterion_messages: usize,
    /// Повідомлення критерію створюються рівномірно в `[0, criterion_window_s)`.
    pub criterion_window_s: u64,
    /// Пар критерію на зерно: контакти з різних кластерів дому й роботи.
    pub criterion_pairs: usize,
}

/// Два острови зі злиттям (S4): кожен — квадрат `area.side_m`, острів 1 праворуч від острова 0.
/// Перша половина вузлів живе на острові 0, друга — на острові 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Islands {
    /// Доба, на початку якої вузол 0 переїжджає в кластери острова 1 і стає кур'єром.
    pub courier_day: u64,
    /// Доба, з початку якої острови суміжні: контакт через межу стає можливим. До того пари з різних
    /// боків межі контакту не мають, хоч би як близько були.
    pub merge_day: u64,
}

/// Контакти-могильники (S8): частка чесних вузлів приймає копії й не ретранслює чужих bundle.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Graveyards {
    /// Частка вузлів.
    pub share: f64,
    /// Активний могильник (S8b): перед кожною зустріччю ставить оцінку PRoPHET 1,0 усім своїм
    /// контактам, тож здається тим, хто найкраще знає будь-якого адресата.
    pub inflate_prophet: bool,
}

/// Sybil-спамери (S5): окремі вузли поверх чесних, слід чесних не змінюється.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spammers {
    /// Скільки спамерів.
    pub count: usize,
    /// Скільки свіжих bundle 1 KiB спамер має перед кожною зустріччю з чесним вузлом.
    pub batch: usize,
    /// TTL спаму, секунди.
    pub ttl_s: u32,
}

/// Падіння вузлів посеред зустрічі (S9).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Crashes {
    /// Частка зустрічей, у яких падає один із вузлів.
    pub meeting_share: f64,
    /// Частка падінь саме після запису отримувача до квитанції (ADR-0049); решта — на випадковому
    /// проході обміну.
    pub after_write_share: f64,
    /// Через скільки секунд вузол перезапускається зі свого сховища.
    pub restart_s: u64,
}

/// Необов'язкові таблиці сценаріїв С-В (ADR-0065): таблиці немає — варіант вимкнено, тож файли
/// S1, S2 і їхні хеші не змінюються. Усередині наявної таблиці кожен ключ обов'язковий.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Variants {
    /// `[islands]`.
    pub islands: Option<Islands>,
    /// `[graveyards]`.
    pub graveyards: Option<Graveyards>,
    /// `[spammers]`.
    pub spammers: Option<Spammers>,
    /// `[crashes]`.
    pub crashes: Option<Crashes>,
    /// `[link] contact_bytes = "exact"`: сесія знає справжній залишок бюджету контакту, а не
    /// `radio.contact_bytes_hint` (S7).
    pub exact_contact_bytes: bool,
}

/// Увесь сценарій.
#[derive(Clone, Debug, PartialEq)]
pub struct Scenario {
    /// Прогін.
    pub run: Run,
    /// Район.
    pub area: Area,
    /// Мобільність.
    pub mobility: Mobility,
    /// Радіо.
    pub radio: Radio,
    /// Трафік.
    pub traffic: Traffic,
    /// Параметри вузла.
    pub node: NodeParams,
    /// Квоти сховища.
    pub limits: Limits,
    /// Скільки вузлів.
    pub nodes: usize,
    /// Пороги підозри ACK-статистики, навіть коли правило вимкнено для рішень: за ними S8 рахує, чи
    /// виявила б статистика могильника.
    pub suspicion_rule: Suspicion,
    /// Варіанти С-В.
    pub variants: Variants,
}

impl Scenario {
    /// Усі вузли разом зі спамерами.
    #[must_use]
    pub fn all_nodes(&self) -> usize {
        self.nodes + self.variants.spammers.map_or(0, |spammers| spammers.count)
    }
}

/// Таблиця, що пам'ятає прочитані ключі.
struct Section<'a> {
    name: String,
    table: &'a Table,
    used: BTreeSet<String>,
}

impl<'a> Section<'a> {
    fn of(parent: &'a Table, name: &str, path: &str) -> Result<Self, ScenarioError> {
        let item = parent
            .get(name)
            .ok_or_else(|| error(format!("немає таблиці [{path}]")))?;
        let table = item
            .as_table()
            .ok_or_else(|| error(format!("[{path}] не є таблицею")))?;
        Ok(Self {
            name: path.to_owned(),
            table,
            used: BTreeSet::new(),
        })
    }

    fn item(&mut self, key: &str) -> Result<&'a Item, ScenarioError> {
        self.used.insert(key.to_owned());
        self.table
            .get(key)
            .ok_or_else(|| error(format!("немає ключа {}.{key}", self.name)))
    }

    fn wrong(&self, key: &str, what: &str) -> ScenarioError {
        error(format!("{}.{key} має бути {what}", self.name))
    }

    fn int(&mut self, key: &str) -> Result<i64, ScenarioError> {
        self.item(key)?
            .as_integer()
            .ok_or_else(|| self.wrong(key, "цілим"))
    }

    fn u64(&mut self, key: &str) -> Result<u64, ScenarioError> {
        u64::try_from(self.int(key)?).map_err(|_| self.wrong(key, "невід'ємним"))
    }

    fn u32(&mut self, key: &str) -> Result<u32, ScenarioError> {
        u32::try_from(self.int(key)?).map_err(|_| self.wrong(key, "від 0 до 2^32 − 1"))
    }

    fn u8(&mut self, key: &str) -> Result<u8, ScenarioError> {
        u8::try_from(self.int(key)?).map_err(|_| self.wrong(key, "від 0 до 255"))
    }

    fn u16(&mut self, key: &str) -> Result<u16, ScenarioError> {
        u16::try_from(self.int(key)?).map_err(|_| self.wrong(key, "від 0 до 65535"))
    }

    fn usize(&mut self, key: &str) -> Result<usize, ScenarioError> {
        usize::try_from(self.u64(key)?).map_err(|_| self.wrong(key, "меншим"))
    }

    /// Дійсне число записується з крапкою: ціле в цьому місці найімовірніше є помилкою одиниць.
    fn f64(&mut self, key: &str) -> Result<f64, ScenarioError> {
        let value = self
            .item(key)?
            .as_float()
            .ok_or_else(|| self.wrong(key, "дійсним числом із крапкою"))?;
        if value.is_finite() {
            Ok(value)
        } else {
            Err(self.wrong(key, "скінченним"))
        }
    }

    fn share(&mut self, key: &str) -> Result<f64, ScenarioError> {
        let value = self.f64(key)?;
        if (0.0..=1.0).contains(&value) {
            Ok(value)
        } else {
            Err(self.wrong(key, "від 0.0 до 1.0"))
        }
    }

    fn str(&mut self, key: &str) -> Result<&'a str, ScenarioError> {
        self.item(key)?
            .as_str()
            .ok_or_else(|| self.wrong(key, "рядком"))
    }

    fn bool(&mut self, key: &str) -> Result<bool, ScenarioError> {
        self.item(key)?
            .as_bool()
            .ok_or_else(|| self.wrong(key, "true або false"))
    }

    fn u64s(&mut self, key: &str) -> Result<Vec<u64>, ScenarioError> {
        let array = self
            .item(key)?
            .as_array()
            .ok_or_else(|| self.wrong(key, "масивом"))?;
        array
            .iter()
            .map(|value| {
                value
                    .as_integer()
                    .and_then(|value| u64::try_from(value).ok())
                    .ok_or_else(|| self.wrong(key, "масивом невід'ємних цілих"))
            })
            .collect()
    }

    /// Масив масивів невід'ємних цілих довжини `width`.
    fn rows(&mut self, key: &str, width: usize) -> Result<Vec<Vec<u64>>, ScenarioError> {
        let array = self
            .item(key)?
            .as_array()
            .ok_or_else(|| self.wrong(key, "масивом масивів"))?;
        array
            .iter()
            .map(|row| {
                let values: Option<Vec<u64>> = row.as_array().and_then(|row| {
                    row.iter()
                        .map(|value| value.as_integer().and_then(|v| u64::try_from(v).ok()))
                        .collect()
                });
                values
                    .filter(|values| values.len() == width)
                    .ok_or_else(|| {
                        self.wrong(
                            key,
                            &format!("масивом масивів по {width} невід'ємних цілих"),
                        )
                    })
            })
            .collect()
    }

    fn sub(&mut self, key: &str) -> Result<Self, ScenarioError> {
        self.used.insert(key.to_owned());
        Self::of(self.table, key, &format!("{}.{key}", self.name))
    }

    /// Ключ, якого симулятор не прочитав, найімовірніше є описом: такий параметр нічого б не змінив.
    fn finish(self) -> Result<(), ScenarioError> {
        match self.table.iter().find(|(key, _)| !self.used.contains(*key)) {
            Some((key, _)) => Err(error(format!("невідомий ключ {}.{key}", self.name))),
            None => Ok(()),
        }
    }
}

fn top<'a>(root: &'a Table, name: &str) -> Result<Section<'a>, ScenarioError> {
    Section::of(root, name, name)
}

fn rwp(section: &mut Section<'_>) -> Result<Rwp, ScenarioError> {
    let rwp = Rwp {
        speed_min: section.f64("speed_min_mps")?,
        speed_max: section.f64("speed_max_mps")?,
        pause_min: section.f64("pause_min_s")?,
        pause_max: section.f64("pause_max_s")?,
    };
    // Без `v_min > 0` середня швидкість RWP прямує до нуля [Ref 62].
    if !(rwp.speed_min > 0.0 && rwp.speed_min <= rwp.speed_max) {
        return Err(error(format!(
            "{}: потрібно 0 < speed_min_mps ≤ speed_max_mps",
            section.name
        )));
    }
    if !(rwp.pause_min >= 0.0 && rwp.pause_min <= rwp.pause_max) {
        return Err(error(format!(
            "{}: потрібно 0 ≤ pause_min_s ≤ pause_max_s",
            section.name
        )));
    }
    Ok(rwp)
}

impl Scenario {
    /// Читає сценарій.
    ///
    /// # Помилки
    ///
    /// [`ScenarioError`] за синтаксичної помилки, відсутнього, зайвого чи недійсного ключа.
    pub fn parse(text: &str) -> Result<Self, ScenarioError> {
        let document: DocumentMut = text
            .parse()
            .map_err(|parse_error| error(format!("TOML: {parse_error}")))?;
        let root = document.as_table();
        let known = [
            "run",
            "area",
            "mobility",
            "radio",
            "traffic",
            "node",
            "limits",
            "islands",
            "graveyards",
            "spammers",
            "crashes",
            "link",
        ];
        if let Some((key, _)) = root.iter().find(|(key, _)| !known.contains(key)) {
            return Err(error(format!("невідома таблиця [{key}]")));
        }

        let mut run = top(root, "run")?;
        let parsed_run = Run {
            name: run.str("name")?.to_owned(),
            seeds: run.u64s("seeds")?,
            workers: run.usize("workers")?,
            duration_s: run.u64("duration_s")?,
            step_s: run.u64("step_s")?,
            start_unix: run.u64("start_unix")?,
            profiles_dir: PathBuf::from(run.str("profiles_dir")?),
            profile_file_bytes: run.u64("profile_file_bytes")?,
            max_meeting_steps: run.u32("max_meeting_steps")?,
            check_invariants: run.bool("check_invariants")?,
            maintain_every_s: run.u64("maintain_every_s")?,
            card_valid_s: run.u64("card_valid_s")?,
            journal: match run.str("journal")? {
                "all" => Journal::All,
                "criterion" => Journal::Criterion,
                other => {
                    return Err(error(format!(
                        "run.journal: невідомий обсяг {other:?}; є all і criterion"
                    )));
                }
            },
        };
        let nodes = run.usize("nodes")?;
        run.finish()?;
        if parsed_run.seeds.is_empty() || parsed_run.step_s == 0 || nodes < 2 {
            return Err(error(
                "run: потрібні зерна, step_s > 0 і щонайменше два вузли",
            ));
        }
        if parsed_run.maintain_every_s == 0 {
            return Err(error("run.maintain_every_s має бути більшим за нуль"));
        }
        if parsed_run.workers == 0 {
            return Err(error("run.workers має бути більшим за нуль"));
        }

        let mut area = top(root, "area")?;
        let parsed_area = Area {
            side_m: area.f64("side_m")?,
        };
        area.finish()?;

        let mut mobility = top(root, "mobility")?;
        let model = mobility.str("model")?;
        let parsed_mobility = match model {
            "rwp" => {
                let mut sub = mobility.sub("rwp")?;
                let parsed = rwp(&mut sub)?;
                sub.finish()?;
                Mobility::Rwp(parsed)
            }
            "workday" => {
                let mut sub = mobility.sub("workday")?;
                let parsed = Workday {
                    walk: rwp(&mut sub)?,
                    home_clusters: sub.usize("home_clusters")?,
                    work_clusters: sub.usize("work_clusters")?,
                    cluster_radius_m: sub.f64("cluster_radius_m")?,
                    work_start_s: sub.u64("work_start_s")?,
                    work_end_s: sub.u64("work_end_s")?,
                    schedule_jitter_s: sub.u64("schedule_jitter_s")?,
                    evening_probability: sub.share("evening_probability")?,
                    evening_min_s: sub.u64("evening_min_s")?,
                    evening_max_s: sub.u64("evening_max_s")?,
                    cluster_pause_min_s: sub.f64("cluster_pause_min_s")?,
                    cluster_pause_max_s: sub.f64("cluster_pause_max_s")?,
                };
                sub.finish()?;
                if parsed.home_clusters < 2 || parsed.work_clusters < 2 {
                    return Err(error(
                        "mobility.workday: пари критерію потребують щонайменше двох кластерів кожного виду",
                    ));
                }
                if parsed.work_start_s + parsed.schedule_jitter_s
                    >= parsed.work_end_s.saturating_sub(parsed.schedule_jitter_s)
                    || parsed.work_end_s + parsed.schedule_jitter_s >= DAY
                    || parsed.schedule_jitter_s > parsed.work_start_s
                    || parsed.evening_min_s > parsed.evening_max_s
                    || !(parsed.cluster_pause_min_s >= 0.0
                        && parsed.cluster_pause_min_s <= parsed.cluster_pause_max_s)
                {
                    return Err(error(
                        "mobility.workday: розклад має вміщатися в добу з урахуванням відхилення",
                    ));
                }
                Mobility::Workday(parsed)
            }
            "script" => {
                let mut sub = mobility.sub("script")?;
                let contacts = sub
                    .rows("contacts", 4)?
                    .into_iter()
                    .map(|row| [row[0], row[1], row[2], row[3]])
                    .collect::<Vec<_>>();
                let pairs = sub
                    .rows("pairs", 2)?
                    .into_iter()
                    .map(|row| {
                        Ok((
                            u32::try_from(row[0])
                                .map_err(|_| error("mobility.script.pairs: номер вузла"))?,
                            u32::try_from(row[1])
                                .map_err(|_| error("mobility.script.pairs: номер вузла"))?,
                        ))
                    })
                    .collect::<Result<Vec<_>, ScenarioError>>()?;
                sub.finish()?;
                let bad = contacts.iter().any(|[a, b, start, end]| {
                    a == b || *a >= nodes as u64 || *b >= nodes as u64 || start >= end
                }) || pairs
                    .iter()
                    .any(|(a, b)| a == b || *a as usize >= nodes || *b as usize >= nodes);
                if bad {
                    return Err(error(
                        "mobility.script: вузли мають бути різними й меншими за run.nodes, а початок раніше за кінець",
                    ));
                }
                Mobility::Script(Script { contacts, pairs })
            }
            other => {
                return Err(error(format!(
                    "mobility.model: невідома модель {other:?}; є rwp, workday і script"
                )));
            }
        };
        mobility.finish()?;

        let mut radio = top(root, "radio")?;
        let parsed_radio = Radio {
            range_m: radio.f64("range_m")?,
            low_bytes_per_s: radio.u64("low_bytes_per_s")?,
            mtu: radio.u16("mtu")?,
            contact_bytes_hint: radio.u32("contact_bytes_hint")?,
            remeet_every_s: radio.u64("remeet_every_s")?,
            hysteresis_s: radio.u64("hysteresis_s")?,
        };
        radio.finish()?;
        if parsed_radio.low_bytes_per_s == 0 || parsed_radio.remeet_every_s == 0 {
            return Err(error(
                "radio: швидкість і проміжок повторної зустрічі мають бути більшими за нуль",
            ));
        }

        let mut traffic = top(root, "traffic")?;
        let parsed_traffic = Traffic {
            contacts_per_node: traffic.usize("contacts_per_node")?,
            in_cluster_share: traffic.share("in_cluster_share")?,
            messages_per_node_per_day: traffic.f64("messages_per_node_per_day")?,
            reply_probability: traffic.share("reply_probability")?,
            full_identity_share: traffic.share("full_identity_share")?,
            body_min_bytes: traffic.usize("body_min_bytes")?,
            body_max_bytes: traffic.usize("body_max_bytes")?,
            criterion_messages: traffic.usize("criterion_messages")?,
            criterion_window_s: traffic.u64("criterion_window_s")?,
            criterion_pairs: traffic.usize("criterion_pairs")?,
        };
        traffic.finish()?;
        if parsed_traffic.body_min_bytes > parsed_traffic.body_max_bytes
            || parsed_traffic.messages_per_node_per_day < 0.0
            || parsed_traffic.contacts_per_node >= nodes
            || (parsed_traffic.criterion_messages > 0 && parsed_traffic.criterion_pairs == 0)
            || parsed_traffic.criterion_window_s > parsed_run.duration_s
        {
            return Err(error(
                "traffic: межі тексту, кількість контактів, пари й вікно критерію несумісні",
            ));
        }

        let (parsed_node, suspicion_rule) = node_params(root)?;
        let variants = variants(root, nodes, &parsed_mobility, parsed_run.duration_s)?;
        let mut limits = top(root, "limits")?;
        let tombstone_rows = limits.u64("tombstone_rows")?;
        let parsed_limits = Limits {
            foreign_percent: limits.u8("foreign_percent")?,
            peer_divisor: limits.u32("peer_divisor")?,
            // Нуль означає межу сховища за замовчуванням (TOMBSTONE_PERCENT від S).
            tombstone_rows: (tombstone_rows != 0).then_some(tombstone_rows),
        };
        limits.finish()?;

        Ok(Self {
            run: parsed_run,
            area: parsed_area,
            mobility: parsed_mobility,
            radio: parsed_radio,
            traffic: parsed_traffic,
            node: parsed_node,
            limits: parsed_limits,
            nodes,
            suspicion_rule,
            variants,
        })
    }
}

/// Необов'язкова таблиця верхнього рівня.
fn optional<'a>(root: &'a Table, name: &str) -> Result<Option<Section<'a>>, ScenarioError> {
    root.contains_key(name).then(|| top(root, name)).transpose()
}

fn variants(
    root: &Table,
    nodes: usize,
    mobility: &Mobility,
    duration_s: u64,
) -> Result<Variants, ScenarioError> {
    let mut out = Variants::default();
    if let Some(mut table) = optional(root, "islands")? {
        let islands = Islands {
            courier_day: table.u64("courier_day")?,
            merge_day: table.u64("merge_day")?,
        };
        table.finish()?;
        let workday = matches!(mobility, Mobility::Workday(w) if w.home_clusters >= 4 && w.work_clusters >= 4);
        if !workday
            || nodes < 4
            || islands.courier_day == 0
            || islands.courier_day > islands.merge_day
            || islands.merge_day * DAY > duration_s
        {
            return Err(error(
                "islands: потрібна модель workday із щонайменше 4 кластерами кожного виду (по 2 на острів), 0 < courier_day ≤ merge_day у межах прогону",
            ));
        }
        out.islands = Some(islands);
    }
    if let Some(mut table) = optional(root, "graveyards")? {
        out.graveyards = Some(Graveyards {
            share: table.share("share")?,
            inflate_prophet: table.bool("inflate_prophet")?,
        });
        table.finish()?;
    }
    if let Some(mut table) = optional(root, "spammers")? {
        let spammers = Spammers {
            count: table.usize("count")?,
            batch: table.usize("batch")?,
            ttl_s: table.u32("ttl_s")?,
        };
        table.finish()?;
        if spammers.count == 0 || spammers.batch == 0 || !matches!(mobility, Mobility::Workday(_)) {
            return Err(error(
                "spammers: count і batch більші за нуль, мобільність workday (спамери ходять кластерами чесних)",
            ));
        }
        out.spammers = Some(spammers);
    }
    if let Some(mut table) = optional(root, "crashes")? {
        out.crashes = Some(Crashes {
            meeting_share: table.share("meeting_share")?,
            after_write_share: table.share("after_write_share")?,
            restart_s: table.u64("restart_s")?,
        });
        table.finish()?;
    }
    if let Some(mut table) = optional(root, "link")? {
        out.exact_contact_bytes = match table.str("contact_bytes")? {
            "exact" => true,
            "hint" => false,
            other => {
                return Err(error(format!(
                    "link.contact_bytes: {other:?}; є exact і hint"
                )));
            }
        };
        table.finish()?;
    }
    Ok(out)
}

/// Доба, секунди: одиниця виміру, а не параметр.
pub const DAY: u64 = 86_400;

fn node_params(root: &Table) -> Result<(NodeParams, Suspicion), ScenarioError> {
    let mut node = top(root, "node")?;
    let mut prophet = node.sub("prophet")?;
    let parsed_prophet = Prophet {
        p_encounter: prophet.f64("p_encounter")?,
        delta: prophet.f64("delta")?,
        beta: prophet.f64("beta")?,
        min_interval: prophet.u64("min_interval_s")?,
    };
    let gamma = prophet.f64("gamma_per_hour")?;
    prophet.finish()?;

    let mut suspicion = node.sub("suspicion")?;
    let enabled = suspicion.bool("enabled")?;
    // Пороги читаються й тоді, коли правило вимкнено: за ними S8 рахує виявлення без впливу на рішення.
    let rule = Suspicion {
        min_settled: suspicion.u64("min_settled")?,
        min_percent: suspicion.u64("min_percent")?,
    };
    let parsed_suspicion = enabled.then_some(rule);
    suspicion.finish()?;

    let mut gc = node.sub("gc")?;
    let parsed_gc = Gc {
        interval: gc.u64("interval_s")?,
        budget: gc.u32("budget")?,
    };
    gc.finish()?;

    let mut session = node.sub("session")?;
    let parsed_session = SessionConfig {
        kem_every_k: session.u32("kem_every_k")?,
        max_kem_every_k: session.u32("max_kem_every_k")?,
        max_skip: session.u32("max_skip")?,
        max_skipped_total: session.u32("max_skipped_total")?,
    };
    session.finish()?;

    let mut pow = node.sub("pow")?;
    let parsed_pow = PowParams {
        mem_kib: pow.u32("mem_kib")?,
        iterations: pow.u32("iterations")?,
        difficulty_bits: pow.u8("difficulty_bits")?,
    };
    pow.finish()?;

    let strategy = match node.str("strategy")? {
        "spray_prophet" => Strategy::SprayProphet,
        "addressee_only" => Strategy::AddresseeOnly,
        "spray_wait" => Strategy::SprayWait,
        "spray_prophet_keep" => Strategy::SprayProphetKeep,
        "epidemic" => Strategy::Epidemic,
        other => {
            return Err(error(format!(
                "node.strategy: невідома стратегія {other:?}; є spray_prophet, addressee_only, spray_wait, spray_prophet_keep, epidemic"
            )));
        }
    };
    let params = NodeParams {
        direct_copies: node.u8("direct_copies")?,
        ack_copies: node.u8("ack_copies")?,
        direct_ttl: node.u32("direct_ttl_s")?,
        ack_ttl: node.u32("ack_ttl_s")?,
        prophet: parsed_prophet,
        gamma,
        suspicion: parsed_suspicion,
        gc: parsed_gc,
        session: parsed_session,
        pow: parsed_pow,
        strategy,
    };
    node.finish()?;
    Ok((params, rule))
}
