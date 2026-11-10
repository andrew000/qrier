//! Мобільність: random waypoint зі стаціонарного початку і спрощена модель «дім/робота».

use crate::draw::{TestRng, chance, index, uniform, unit};
use crate::scenario::{DAY, Mobility, Rwp, Scenario, Workday};

/// Точка на площині, метри.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    /// Схід.
    pub x: f64,
    /// Північ.
    pub y: f64,
}

impl Point {
    fn distance(self, other: Self) -> f64 {
        (self.x - other.x).hypot(self.y - other.y)
    }

    fn toward(self, other: Self, step: f64) -> Self {
        let distance = self.distance(other);
        if distance <= step {
            return other;
        }
        let share = step / distance;
        Self {
            x: self.x + (other.x - self.x) * share,
            y: self.y + (other.y - self.y) * share,
        }
    }
}

/// Область для точок маршруту.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Region {
    Square(f64),
    Disc(Point, f64),
}

impl Region {
    fn sample(self, rng: &mut TestRng) -> Point {
        match self {
            Self::Square(side) => Point {
                x: side * unit(rng),
                y: side * unit(rng),
            },
            Self::Disc(center, radius) => {
                // Корінь дає рівномірну густину на диску.
                let r = radius * unit(rng).sqrt();
                let angle = core::f64::consts::TAU * unit(rng);
                Point {
                    x: center.x + r * angle.cos(),
                    y: center.y + r * angle.sin(),
                }
            }
        }
    }
}

/// Рух за маршрутом усередині області: відрізок або пауза.
#[derive(Clone, Copy, Debug)]
struct Walker {
    at: Point,
    target: Point,
    speed: f64,
    pause_left: f64,
}

impl Walker {
    fn paused(at: Point, pause: f64) -> Self {
        Self {
            at,
            target: at,
            speed: 0.0,
            pause_left: pause,
        }
    }

    fn heading(at: Point, target: Point, speed: f64) -> Self {
        Self {
            at,
            target,
            speed,
            pause_left: 0.0,
        }
    }

    /// Рух на `dt` секунд. Залишок кроку після прибуття йде в паузу, а після паузи в новий відрізок.
    fn advance(&mut self, mut dt: f64, region: Region, rwp: &Rwp, rng: &mut TestRng) {
        while dt > 0.0 {
            if self.pause_left > 0.0 {
                let spent = self.pause_left.min(dt);
                self.pause_left -= spent;
                dt -= spent;
                if self.pause_left <= 0.0 {
                    self.target = region.sample(rng);
                    self.speed = uniform(rng, rwp.speed_min, rwp.speed_max);
                }
                continue;
            }
            if self.speed <= 0.0 {
                // Початок без руху й без паузи: новий відрізок.
                self.target = region.sample(rng);
                self.speed = uniform(rng, rwp.speed_min, rwp.speed_max);
            }
            let left = self.at.distance(self.target);
            let travel = left / self.speed;
            if travel > dt {
                self.at = self.at.toward(self.target, self.speed * dt);
                return;
            }
            self.at = self.target;
            dt -= travel;
            self.speed = 0.0;
            self.pause_left = uniform(rng, rwp.pause_min, rwp.pause_max);
            if self.pause_left <= 0.0 {
                // Нульова пауза: одразу новий відрізок, інакше цикл не просувався б.
                self.target = region.sample(rng);
                self.speed = uniform(rng, rwp.speed_min, rwp.speed_max);
            }
        }
    }
}

/// Середня довжина відрізка між двома рівномірними точками квадрата зі стороною 1:
/// `(2 + √2 + 5·ln(1 + √2)) / 15`. Це математична стала, а не параметр.
fn mean_square_distance() -> f64 {
    let sqrt2 = core::f64::consts::SQRT_2;
    (2.0 + sqrt2 + 5.0 * (1.0 + sqrt2).ln()) / 15.0
}

/// Середнє `1/V` для швидкості, рівномірної на `[min, max]`.
fn mean_inverse_speed(rwp: &Rwp) -> f64 {
    if rwp.speed_max - rwp.speed_min < f64::EPSILON * rwp.speed_max {
        1.0 / rwp.speed_min
    } else {
        (rwp.speed_max / rwp.speed_min).ln() / (rwp.speed_max - rwp.speed_min)
    }
}

/// Стаціонарний стан RWP на квадраті: частка часу в паузі дорівнює `E[пауза] / (E[пауза] + E[рух])`
/// за теоремою відновлення з винагородою; у русі відрізок вибирається з вагою його тривалості, тобто
/// густина пропорційна довжині і `1/v`, а точка на відрізку рівномірна; у паузі точка рівномірна, а
/// залишок паузи береться з розподілу, зваженого довжиною. Так стартує й [Ref 63]; текст статті не
/// звірено, тому вивід наведено тут повністю.
fn stationary(side: f64, rwp: &Rwp, rng: &mut TestRng) -> Walker {
    let region = Region::Square(side);
    let mean_pause = f64::midpoint(rwp.pause_min, rwp.pause_max);
    let mean_travel = side * mean_square_distance() * mean_inverse_speed(rwp);
    if chance(rng, mean_pause / (mean_pause + mean_travel)) {
        // Довжина паузи з густиною, пропорційною довжині: обернена функція розподілу.
        let (low, high) = (rwp.pause_min, rwp.pause_max);
        let length = (low * low + unit(rng) * (high * high - low * low)).sqrt();
        return Walker::paused(region.sample(rng), length * unit(rng));
    }
    let longest = side * core::f64::consts::SQRT_2;
    let (from, to) = loop {
        let from = region.sample(rng);
        let to = region.sample(rng);
        if unit(rng) * longest < from.distance(to) {
            break (from, to);
        }
    };
    // Густина швидкості пропорційна 1/v: v = min · (max/min)^u.
    let speed = rwp.speed_min * (rwp.speed_max / rwp.speed_min).powf(unit(rng));
    let share = unit(rng);
    let at = Point {
        x: from.x + (to.x - from.x) * share,
        y: from.y + (to.y - from.y) * share,
    };
    Walker::heading(at, to, speed)
}

/// Що робить вузол моделі «дім/робота».
#[derive(Clone, Copy, Debug, PartialEq)]
enum Activity {
    Home,
    ToWork,
    Work,
    ToEvening,
    Evening { until: f64 },
    ToHome,
}

/// Розклад однієї доби, секунди від півночі.
#[derive(Clone, Copy, Debug)]
struct Day {
    index: u64,
    leave_home: f64,
    leave_work: f64,
    evening: Option<f64>,
}

#[derive(Clone, Copy, Debug)]
struct Commuter {
    home: usize,
    work: usize,
    activity: Activity,
    walker: Walker,
    day: Day,
    /// Місце вечірньої поїздки: рух іде в кластері навколо нього.
    evening_center: Point,
}

/// Розташування кластерів і належність вузлів до них.
#[derive(Clone, Debug, PartialEq)]
pub struct Clusters {
    /// Центри домашніх кластерів.
    pub homes: Vec<Point>,
    /// Центри робочих кластерів.
    pub works: Vec<Point>,
    /// Домашній кластер кожного вузла.
    pub home_of: Vec<usize>,
    /// Робочий кластер кожного вузла.
    pub work_of: Vec<usize>,
    /// Острів кожного домашнього кластера (S4); без островів усі нульові.
    pub home_island: Vec<usize>,
    /// Острів кожного робочого кластера.
    pub work_island: Vec<usize>,
}

impl Clusters {
    /// Острів вузла на початку прогону: за його домашнім кластером.
    #[must_use]
    pub fn island_of(&self, node: usize) -> usize {
        self.home_island[self.home_of[node]]
    }
}

#[derive(Clone, Debug)]
enum Movers {
    Rwp(Rwp, Vec<Walker>),
    Workday(Workday, Vec<Commuter>),
    /// Заданий слід: положень немає, контакти задано файлом.
    Script(usize),
}

/// Положення всіх вузлів у часі.
#[derive(Clone, Debug)]
pub struct World {
    side: f64,
    movers: Movers,
    clusters: Option<Clusters>,
    time: f64,
    /// Коли вузол 0 переїжджає в кластери острова 1 (S4), секунди; `None` — переїзду немає або вже був.
    courier_at: Option<f64>,
}

fn plan_day(workday: &Workday, index: u64, rng: &mut TestRng) -> Day {
    // Відхилення в межах u32 секунд: дробова частина не потрібна.
    #[allow(clippy::cast_precision_loss)]
    let jitter = workday.schedule_jitter_s as f64;
    #[allow(clippy::cast_precision_loss)]
    let (start, end) = (workday.work_start_s as f64, workday.work_end_s as f64);
    #[allow(clippy::cast_precision_loss)]
    let (evening_min, evening_max) = (workday.evening_min_s as f64, workday.evening_max_s as f64);
    let evening =
        chance(rng, workday.evening_probability).then(|| uniform(rng, evening_min, evening_max));
    Day {
        index,
        leave_home: start + uniform(rng, -jitter, jitter),
        leave_work: end + uniform(rng, -jitter, jitter),
        evening,
    }
}

/// Вузли в домашніх кластерах на початку: пауза й розклад першої доби.
fn commuters(workday: &Workday, clusters: &Clusters, rng: &mut TestRng) -> Vec<Commuter> {
    clusters
        .home_of
        .iter()
        .zip(&clusters.work_of)
        .map(|(&home, &work)| {
            let region = Region::Disc(clusters.homes[home], workday.cluster_radius_m);
            let pause = uniform(
                rng,
                workday.cluster_pause_min_s,
                workday.cluster_pause_max_s,
            );
            let at = region.sample(rng);
            Commuter {
                home,
                work,
                activity: Activity::Home,
                walker: Walker::paused(at, pause),
                day: plan_day(workday, 0, rng),
                evening_center: at,
            }
        })
        .collect()
}

/// Два острови (S4): кожен — квадрат `side`, острів 1 зсунуто праворуч на `side`. Половина кластерів
/// кожного виду на кожному острові; перша половина вузлів живе й працює на острові 0, друга — на 1.
fn island_clusters(workday: &Workday, side: f64, nodes: usize, rng: &mut TestRng) -> Clusters {
    let margin = workday.cluster_radius_m.min(side / 2.0);
    let split = |count: usize| [count / 2, count - count / 2];
    let place = |count: usize, rng: &mut TestRng| -> (Vec<Point>, Vec<usize>) {
        let mut points = Vec::with_capacity(count);
        let mut islands = Vec::with_capacity(count);
        for (island, part) in split(count).into_iter().enumerate() {
            // Номер острова 0 або 1 точно подається в f64.
            #[allow(clippy::cast_precision_loss)]
            let x0 = island as f64 * side;
            for _ in 0..part {
                points.push(Point {
                    x: x0 + uniform(rng, margin, side - margin),
                    y: uniform(rng, margin, side - margin),
                });
                islands.push(island);
            }
        }
        (points, islands)
    };
    let (homes, home_island) = place(workday.home_clusters, rng);
    let (works, work_island) = place(workday.work_clusters, rng);
    let pick = |count: usize, island: usize, rng: &mut TestRng| {
        let [first, second] = split(count);
        if island == 0 {
            index(rng, first)
        } else {
            first + index(rng, second)
        }
    };
    let island_of = |node: usize| usize::from(node >= nodes / 2);
    let home_of = (0..nodes)
        .map(|node| pick(workday.home_clusters, island_of(node), rng))
        .collect();
    let work_of = (0..nodes)
        .map(|node| pick(workday.work_clusters, island_of(node), rng))
        .collect();
    Clusters {
        homes,
        works,
        home_of,
        work_of,
        home_island,
        work_island,
    }
}

impl World {
    /// Початковий стан у момент 0.
    #[must_use]
    pub fn new(scenario: &Scenario, rng: &mut TestRng) -> Self {
        let side = scenario.area.side_m;
        match scenario.mobility.clone() {
            Mobility::Script(_) => Self {
                side,
                movers: Movers::Script(scenario.nodes),
                clusters: None,
                time: 0.0,
                courier_at: None,
            },
            Mobility::Rwp(rwp) => Self {
                side,
                movers: Movers::Rwp(
                    rwp,
                    (0..scenario.nodes)
                        .map(|_| stationary(side, &rwp, rng))
                        .collect(),
                ),
                clusters: None,
                time: 0.0,
                courier_at: None,
            },
            Mobility::Workday(workday) => {
                // Центри кластерів не ближче за радіус до краю району.
                let margin = workday.cluster_radius_m.min(side / 2.0);
                let center = |rng: &mut TestRng| Point {
                    x: uniform(rng, margin, side - margin),
                    y: uniform(rng, margin, side - margin),
                };
                let clusters = if scenario.variants.islands.is_some() {
                    island_clusters(&workday, side, scenario.nodes, rng)
                } else {
                    let homes: Vec<Point> =
                        (0..workday.home_clusters).map(|_| center(rng)).collect();
                    let works: Vec<Point> =
                        (0..workday.work_clusters).map(|_| center(rng)).collect();
                    let home_of: Vec<usize> = (0..scenario.nodes)
                        .map(|_| index(rng, workday.home_clusters))
                        .collect();
                    let work_of: Vec<usize> = (0..scenario.nodes)
                        .map(|_| index(rng, workday.work_clusters))
                        .collect();
                    Clusters {
                        home_island: vec![0; homes.len()],
                        work_island: vec![0; works.len()],
                        homes,
                        works,
                        home_of,
                        work_of,
                    }
                };
                let commuters = commuters(&workday, &clusters, rng);
                // Доба в секундах точно подається в f64.
                #[allow(clippy::cast_precision_loss)]
                let courier_at = scenario
                    .variants
                    .islands
                    .map(|islands| (islands.courier_day * DAY) as f64);
                Self {
                    side,
                    movers: Movers::Workday(workday, commuters),
                    clusters: Some(clusters),
                    time: 0.0,
                    courier_at,
                }
            }
        }
    }

    /// Спамери S5: окремий світ із тими самими кластерами, що й чесні вузли, і власним генератором,
    /// тож слід чесних не змінюється. Дім і робота кожного спамера — випадкові кластери.
    #[must_use]
    pub fn joining(
        scenario: &Scenario,
        clusters: &Clusters,
        count: usize,
        rng: &mut TestRng,
    ) -> Self {
        let Mobility::Workday(workday) = scenario.mobility.clone() else {
            // Сценарій зі спамерами вимагає моделі workday: це перевіряє розбір.
            return Self {
                side: scenario.area.side_m,
                movers: Movers::Script(count),
                clusters: None,
                time: 0.0,
                courier_at: None,
            };
        };
        let mut own = clusters.clone();
        own.home_of = (0..count).map(|_| index(rng, own.homes.len())).collect();
        own.work_of = (0..count).map(|_| index(rng, own.works.len())).collect();
        let commuters = commuters(&workday, &own, rng);
        Self {
            side: scenario.area.side_m,
            movers: Movers::Workday(workday, commuters),
            clusters: Some(own),
            time: 0.0,
            courier_at: None,
        }
    }

    /// Кластери моделі «дім/робота»; для RWP їх немає.
    #[must_use]
    pub const fn clusters(&self) -> Option<&Clusters> {
        self.clusters.as_ref()
    }

    /// Поточний час, секунди від початку.
    #[must_use]
    pub const fn time(&self) -> f64 {
        self.time
    }

    /// Швидкості вузлів RWP, м/с: нуль у паузі. Для інших моделей `None`. Потрібні лише для V1.
    #[must_use]
    pub fn velocities(&self) -> Option<Vec<Point>> {
        let Movers::Rwp(_, walkers) = &self.movers else {
            return None;
        };
        Some(
            walkers
                .iter()
                .map(|walker| {
                    let distance = walker.at.distance(walker.target);
                    if walker.pause_left > 0.0 || walker.speed <= 0.0 || distance <= 0.0 {
                        Point { x: 0.0, y: 0.0 }
                    } else {
                        Point {
                            x: (walker.target.x - walker.at.x) / distance * walker.speed,
                            y: (walker.target.y - walker.at.y) / distance * walker.speed,
                        }
                    }
                })
                .collect(),
        )
    }

    /// Положення вузлів.
    pub fn positions(&self) -> Vec<Point> {
        match &self.movers {
            Movers::Rwp(_, walkers) => walkers.iter().map(|walker| walker.at).collect(),
            Movers::Script(nodes) => vec![Point { x: 0.0, y: 0.0 }; *nodes],
            Movers::Workday(_, commuters) => commuters
                .iter()
                .map(|commuter| commuter.walker.at)
                .collect(),
        }
    }

    /// Рух на `dt` секунд.
    pub fn advance(&mut self, dt: f64, rng: &mut TestRng) {
        let end = self.time + dt;
        match &mut self.movers {
            Movers::Rwp(rwp, walkers) => {
                let region = Region::Square(self.side);
                for walker in walkers {
                    walker.advance(dt, region, rwp, rng);
                }
            }
            Movers::Script(_) => {}
            Movers::Workday(workday, commuters) => {
                if let (Some(at), Some(clusters)) = (self.courier_at, self.clusters.as_ref())
                    && end >= at
                    && let Some(courier) = commuters.first_mut()
                {
                    // Кур'єр S4: вузол 0 отримує дім і роботу на острові 1 і сам іде туди.
                    let first_home = clusters.home_island.iter().filter(|&&i| i == 0).count();
                    let first_work = clusters.work_island.iter().filter(|&&i| i == 0).count();
                    courier.home = first_home + index(rng, clusters.homes.len() - first_home);
                    courier.work = first_work + index(rng, clusters.works.len() - first_work);
                    self.courier_at = None;
                }
                let clusters = self.clusters.as_ref();
                if let Some(clusters) = clusters {
                    for commuter in commuters {
                        commute(commuter, workday, clusters, self.side, end, dt, rng);
                    }
                }
            }
        }
        self.time = end;
    }
}

/// Один крок вузла моделі «дім/робота». Перехід між діями відбувається на межі кроку: похибка не
/// більша за крок.
fn commute(
    commuter: &mut Commuter,
    workday: &Workday,
    clusters: &Clusters,
    side: f64,
    end: f64,
    dt: f64,
    rng: &mut TestRng,
) {
    // Доба в секундах точно подається в f64.
    #[allow(clippy::cast_precision_loss)]
    let day_len = DAY as f64;
    // Час невід'ємний і менший за 2^53.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let day_index = (end / day_len).floor() as u64;
    if day_index != commuter.day.index {
        commuter.day = plan_day(workday, day_index, rng);
    }
    #[allow(clippy::cast_precision_loss)]
    let clock = end - day_index as f64 * day_len;
    let radius = workday.cluster_radius_m;
    let home = Region::Disc(clusters.homes[commuter.home], radius);
    let work = Region::Disc(clusters.works[commuter.work], radius);
    let walk = &workday.walk;
    // У кластері люди здебільшого стоять: та сама швидкість переходу, але довші паузи (РС9 (а)).
    let stay = Rwp {
        pause_min: workday.cluster_pause_min_s,
        pause_max: workday.cluster_pause_max_s,
        ..*walk
    };
    let travel = |target: Point, rng: &mut TestRng, at: Point| {
        Walker::heading(at, target, uniform(rng, walk.speed_min, walk.speed_max))
    };
    let at = commuter.walker.at;
    match commuter.activity {
        Activity::Home if clock >= commuter.day.leave_home && clock < commuter.day.leave_work => {
            commuter.activity = Activity::ToWork;
            commuter.walker = travel(work.sample(rng), rng, at);
        }
        Activity::Work if clock >= commuter.day.leave_work || clock < commuter.day.leave_home => {
            if commuter.day.evening.is_some() {
                commuter.activity = Activity::ToEvening;
                // Як і центри кластерів, не ближче за радіус до краю: інакше диск руху виходить за район.
                // Вечірня поїздка — на своєму острові (S4); без островів зсув нульовий.
                let margin = workday.cluster_radius_m.min(side / 2.0);
                #[allow(clippy::cast_precision_loss)]
                let x0 = clusters.home_island[commuter.home] as f64 * side;
                let spot = Point {
                    x: x0 + uniform(rng, margin, side - margin),
                    y: uniform(rng, margin, side - margin),
                };
                commuter.walker = travel(spot, rng, at);
            } else {
                commuter.activity = Activity::ToHome;
                commuter.walker = travel(home.sample(rng), rng, at);
            }
        }
        Activity::Evening { until } if end >= until => {
            commuter.activity = Activity::ToHome;
            commuter.walker = travel(home.sample(rng), rng, at);
        }
        _ => {}
    }
    match commuter.activity {
        Activity::Home => commuter.walker.advance(dt, home, &stay, rng),
        Activity::Work => commuter.walker.advance(dt, work, &stay, rng),
        Activity::Evening { .. } => {
            let spot = Region::Disc(commuter.evening_center, radius);
            commuter.walker.advance(dt, spot, &stay, rng);
        }
        Activity::ToWork | Activity::ToEvening | Activity::ToHome => {
            let walker = commuter.walker;
            let at = walker.at.toward(walker.target, walker.speed * dt);
            commuter.walker.at = at;
            if at == walker.target {
                let pause = uniform(rng, stay.pause_min, stay.pause_max);
                commuter.walker = Walker::paused(at, pause);
                commuter.activity = match commuter.activity {
                    Activity::ToWork => Activity::Work,
                    Activity::ToEvening => {
                        commuter.evening_center = at;
                        Activity::Evening {
                            until: end + commuter.day.evening.unwrap_or(0.0),
                        }
                    }
                    _ => Activity::Home,
                };
            }
        }
    }
}
