//! Satisfiability of path conditions: booleans, linear arithmetic by
//! Fourier–Motzkin elimination, and prefix / suffix / contains / length /
//! equality of strings. `Unsat` is only answered with a proof; anything the
//! procedure cannot decide is `Unknown`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_DISJUNCTS: usize = 128;
const MAX_ROWS: usize = 400;
const MAX_LEN: i128 = 256;

#[derive(Clone, Debug, PartialEq)]
pub enum Cond {
    True,
    False,
    And(Vec<Cond>),
    Or(Vec<Cond>),
    Not(Box<Cond>),
    Lin(Lin),
    Str(String, StrOp, String),
    Bool(String),
    /// Something the solver does not model.
    Opaque,
    /// Holds when it is true, says nothing when negated (reference equality).
    OneWay(Box<Cond>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrOp {
    Eq,
    Prefix,
    Suffix,
    Contains,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Le,
    Lt,
    Eq,
    Ne,
}

/// `Σ coefficient·variable + constant  cmp  0`
#[derive(Clone, Debug, PartialEq)]
pub struct Lin {
    pub terms: BTreeMap<String, i128>,
    pub constant: i128,
    pub cmp: Cmp,
}

/// What is known about variables, gathered while reading the code.
#[derive(Default)]
pub struct Types {
    /// Integer-valued: strict bounds may be tightened.
    pub ints: BTreeSet<String>,
    /// Surely a string rather than a collection.
    pub strings: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i128),
    Str(String),
    Bool(bool),
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Sat(BTreeMap<String, Value>),
    Unsat,
    Unknown,
}

#[derive(Clone)]
enum Literal {
    Lin(Lin),
    /// A negated ordering of values not known to be integers: NaN or an
    /// undefined value satisfies it, so it proves nothing on its own.
    Weak(Lin),
    Str(String, StrOp, String, bool),
    Bool(String, bool),
}

/// The name of the length of a string variable.
pub fn length_of(var: &str) -> String {
    format!("len:{var}")
}

pub fn solve(conds: &[Cond], types: &Types) -> Verdict {
    let mut disjuncts: Vec<(Vec<Literal>, bool)> = vec![(Vec::new(), true)];
    for c in conds {
        let Some(next) = dnf(c, false, types).and_then(|d| product(&disjuncts, &d)) else {
            return Verdict::Unknown;
        };
        disjuncts = next;
    }
    let mut unknown = false;
    for (literals, exact) in disjuncts {
        match conjunction(&literals, types) {
            Verdict::Sat(model) if exact => return Verdict::Sat(model),
            Verdict::Sat(_) | Verdict::Unknown => unknown = true,
            Verdict::Unsat => {}
        }
    }
    if unknown {
        Verdict::Unknown
    } else {
        Verdict::Unsat
    }
}

/// Alternatives of literals; `false` marks one that dropped an unmodelled part.
type Dnf = Vec<(Vec<Literal>, bool)>;

fn product(a: &Dnf, b: &Dnf) -> Option<Dnf> {
    if a.len().saturating_mul(b.len()) > MAX_DISJUNCTS {
        return None;
    }
    let mut out = Vec::new();
    for (x, ex) in a {
        for (y, ey) in b {
            out.push((x.iter().chain(y).cloned().collect(), *ex && *ey));
        }
    }
    Some(out)
}

fn dnf(c: &Cond, negated: bool, types: &Types) -> Option<Dnf> {
    let one = |l| Some(vec![(vec![l], true)]);
    let free = || Some(vec![(Vec::new(), false)]);
    match c {
        Cond::True | Cond::False => Some(if (*c == Cond::True) != negated {
            vec![(Vec::new(), true)]
        } else {
            Vec::new()
        }),
        Cond::Not(inner) => dnf(inner, !negated, types),
        Cond::And(parts) | Cond::Or(parts) => {
            if matches!(c, Cond::And(_)) != negated {
                let mut all = vec![(Vec::new(), true)];
                for p in parts {
                    all = product(&all, &dnf(p, negated, types)?)?;
                }
                Some(all)
            } else {
                let mut any = Vec::new();
                for p in parts {
                    any.extend(dnf(p, negated, types)?);
                    if any.len() > MAX_DISJUNCTS {
                        return None;
                    }
                }
                Some(any)
            }
        }
        Cond::Opaque => free(),
        Cond::OneWay(inner) if !negated => dnf(inner, false, types),
        Cond::OneWay(_) => free(),
        Cond::Bool(v) => one(Literal::Bool(v.clone(), !negated)),
        Cond::Str(v, op, s) => one(Literal::Str(v.clone(), *op, s.clone(), !negated)),
        Cond::Lin(lin) => {
            let mut lin = lin.clone();
            if negated {
                let ordered = matches!(lin.cmp, Cmp::Le | Cmp::Lt);
                let integral = |v: &String| types.ints.contains(v) || v.starts_with("len:");
                lin = negate(lin);
                if ordered && !lin.terms.keys().all(integral) {
                    return one(Literal::Weak(lin));
                }
            }
            if lin.cmp != Cmp::Ne {
                return one(Literal::Lin(lin));
            }
            let below = Lin {
                cmp: Cmp::Lt,
                ..lin.clone()
            };
            let mut above = flip(lin);
            above.cmp = Cmp::Lt;
            Some(vec![
                (vec![Literal::Lin(below)], true),
                (vec![Literal::Lin(above)], true),
            ])
        }
    }
}

fn flip(mut l: Lin) -> Lin {
    l.terms.values_mut().for_each(|c| *c = c.saturating_neg());
    l.constant = l.constant.saturating_neg();
    l
}

fn negate(l: Lin) -> Lin {
    match l.cmp {
        Cmp::Eq => Lin { cmp: Cmp::Ne, ..l },
        Cmp::Ne => Lin { cmp: Cmp::Eq, ..l },
        Cmp::Le => Lin {
            cmp: Cmp::Lt,
            ..flip(l)
        },
        Cmp::Lt => Lin {
            cmp: Cmp::Le,
            ..flip(l)
        },
    }
}

/// Solves with variables known to be equal merged into one.
fn conjunction(literals: &[Literal], types: &Types) -> Verdict {
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let root = |names: &BTreeMap<String, String>, v: &str| {
        let mut v = v.to_string();
        while let Some(next) = names.get(&v) {
            v = next.clone();
        }
        v
    };
    for l in literals {
        let Literal::Lin(lin) = l else { continue };
        let terms: Vec<_> = lin.terms.iter().collect();
        if let [(a, x), (b, y)] = terms[..] {
            if lin.cmp == Cmp::Eq && lin.constant == 0 && x.abs() == 1 && *x == -y {
                let (a, b) = (root(&names, a), root(&names, b));
                if a != b {
                    let (keep, drop) = if a.len() <= b.len() { (a, b) } else { (b, a) };
                    names.insert(length_of(&drop), length_of(&keep));
                    names.insert(drop, keep);
                }
            }
        }
    }
    if names.is_empty() {
        return merged(literals, types);
    }
    let name = |v: &String| root(&names, v);
    let row = |lin: &Lin| {
        let mut terms = BTreeMap::new();
        for (v, c) in &lin.terms {
            let sum: &mut i128 = terms.entry(name(v)).or_default();
            *sum = sum.saturating_add(*c);
        }
        terms.retain(|_, c| *c != 0);
        Lin {
            terms,
            constant: lin.constant,
            cmp: lin.cmp,
        }
    };
    let renamed: Vec<Literal> = literals
        .iter()
        .map(|l| match l {
            Literal::Bool(v, b) => Literal::Bool(name(v), *b),
            Literal::Str(v, op, s, b) => Literal::Str(name(v), *op, s.clone(), *b),
            Literal::Lin(lin) => Literal::Lin(row(lin)),
            Literal::Weak(lin) => Literal::Weak(row(lin)),
        })
        .collect();
    let types = Types {
        ints: types.ints.iter().map(name).collect(),
        strings: types.strings.iter().map(name).collect(),
    };
    let verdict = merged(&renamed, &types);
    let Verdict::Sat(mut model) = verdict else {
        return verdict;
    };
    for alias in names.keys().filter(|v| !v.starts_with("len:")) {
        if let Some(value) = model.get(&root(&names, alias)).cloned() {
            model.insert(alias.clone(), value);
        }
    }
    Verdict::Sat(model)
}

fn merged(literals: &[Literal], types: &Types) -> Verdict {
    let mut bools: HashMap<&str, bool> = HashMap::new();
    let mut strings: BTreeMap<&str, Vec<(StrOp, &str, bool)>> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut weak = Vec::new();
    for l in literals {
        match l {
            Literal::Bool(v, b) => {
                if *bools.entry(v).or_insert(*b) != *b {
                    return Verdict::Unsat;
                }
            }
            Literal::Str(v, op, s, b) => strings.entry(v).or_default().push((*op, s, *b)),
            Literal::Lin(lin) => rows.push(lin.clone()),
            Literal::Weak(lin) => weak.push(lin.clone()),
        }
    }
    // a comparison that holds shows its operands are numbers
    let anchored: BTreeSet<&String> = rows.iter().flat_map(|r| r.terms.keys()).collect();
    let (firm, doubtful): (Vec<Lin>, Vec<Lin>) = weak
        .into_iter()
        .partition(|r| r.terms.keys().all(|v| anchored.contains(v)));
    rows.extend(firm);
    let mut ints = types.ints.clone();
    // lengths are non-negative integers, and required fragments bound them below
    let mentioned: BTreeSet<String> = rows
        .iter()
        .flat_map(|r| r.terms.keys())
        .filter(|v| v.starts_with("len:"))
        .cloned()
        .chain(strings.keys().map(|v| length_of(v)))
        .collect();
    for name in mentioned {
        ints.insert(name.clone());
        let var = &name[4..];
        let need = strings
            .get(var)
            .map_or(0, |ops| minimum_length(ops, types.strings.contains(var)));
        rows.push(Lin {
            terms: [(name.clone(), -1)].into(),
            constant: need as i128,
            cmp: Cmp::Le,
        });
        if let Some(ops) = strings.get(var) {
            if let Some((_, s, _)) = ops.iter().find(|o| o.0 == StrOp::Eq && o.2) {
                if types.strings.contains(var) || rows.iter().any(|r| r.terms.contains_key(&name)) {
                    rows.push(Lin {
                        terms: [(name.clone(), 1)].into(),
                        constant: -(s.chars().count() as i128),
                        cmp: Cmp::Eq,
                    });
                }
            }
        }
    }
    for (var, ops) in &strings {
        if contradicts(ops, types.strings.contains(*var)) {
            return Verdict::Unsat;
        }
    }
    let all = rows.iter().cloned().chain(doubtful.iter().cloned());
    let numbers = match linear(all.collect(), &ints) {
        Verdict::Sat(m) => m,
        Verdict::Unsat if !doubtful.is_empty() => {
            return match linear(rows, &ints) {
                Verdict::Unsat => Verdict::Unsat,
                _ => Verdict::Unknown,
            }
        }
        other => return other,
    };

    let mut model = BTreeMap::new();
    for (v, b) in bools {
        model.insert(v.to_string(), Value::Bool(b));
    }
    for (var, ops) in &strings {
        let length = match numbers.get(&length_of(var)) {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let Some(value) = string_witness(ops, length) else {
            return Verdict::Unknown;
        };
        model.insert(var.to_string(), Value::Str(value));
    }
    for (var, value) in numbers {
        match var.strip_prefix("len:") {
            None if model.contains_key(&var) => return Verdict::Unknown,
            None => {
                model.insert(var, value);
            }
            Some(s) if model.contains_key(s) => {}
            Some(s) => match value {
                Value::Int(n) if n <= MAX_LEN => {
                    model.insert(s.to_string(), Value::Str(filler(n as usize)));
                }
                _ => return Verdict::Unknown,
            },
        }
    }
    Verdict::Sat(model)
}

fn filler(n: usize) -> String {
    "1234567890".chars().cycle().take(n).collect()
}

/// A lower bound on the length that holds for strings, and for collections too
/// when the variable might be one.
fn minimum_length(ops: &[(StrOp, &str, bool)], string: bool) -> usize {
    ops.iter()
        .filter(|o| o.2)
        .map(|(op, s, _)| match op {
            StrOp::Contains if !string => usize::from(!s.is_empty()),
            StrOp::Eq if !string => 0,
            _ => s.chars().count(),
        })
        .max()
        .unwrap_or(0)
}

fn holds(value: &str, op: StrOp, s: &str) -> bool {
    match op {
        StrOp::Eq => value == s,
        StrOp::Prefix => value.starts_with(s),
        StrOp::Suffix => value.ends_with(s),
        StrOp::Contains => value.contains(s),
    }
}

fn contradicts(ops: &[(StrOp, &str, bool)], string: bool) -> bool {
    let positive = || ops.iter().filter(|o| o.2);
    for &(op, s, want) in ops {
        for &(p_op, p, _) in positive() {
            let clash = match (p_op, op, want) {
                // a fixed value decides everything else
                (StrOp::Eq, _, _) if op == StrOp::Eq || string => holds(p, op, s) != want,
                (StrOp::Prefix, StrOp::Prefix, true) => !p.starts_with(s) && !s.starts_with(p),
                (StrOp::Suffix, StrOp::Suffix, true) => !p.ends_with(s) && !s.ends_with(p),
                (StrOp::Prefix, StrOp::Prefix, false) => p.starts_with(s),
                (StrOp::Suffix, StrOp::Suffix, false) => p.ends_with(s),
                (StrOp::Contains, StrOp::Contains, false) if !string => p == s,
                (StrOp::Prefix | StrOp::Suffix | StrOp::Contains, StrOp::Contains, false) => {
                    p.contains(s)
                }
                _ => false,
            };
            if clash {
                return true;
            }
        }
    }
    false
}

/// A value satisfying every constraint, checked before it is returned.
fn string_witness(ops: &[(StrOp, &str, bool)], length: Option<i128>) -> Option<String> {
    let fits = |v: &String| {
        ops.iter().all(|(op, s, want)| holds(v, *op, s) == *want)
            && length.is_none_or(|n| v.chars().count() as i128 == n)
    };
    let of = |kind| {
        ops.iter()
            .filter(move |o| o.2 && o.0 == kind)
            .map(|o| o.1)
            .max_by_key(|s| s.len())
            .unwrap_or("")
    };
    if let Some(o) = ops.iter().find(|o| o.0 == StrOp::Eq && o.2) {
        let v = o.1.to_string();
        return fits(&v).then_some(v);
    }
    let prefix = of(StrOp::Prefix);
    let middle: String = ops
        .iter()
        .filter(|o| o.2 && o.0 == StrOp::Contains)
        .filter(|o| !prefix.contains(o.1) && !of(StrOp::Suffix).contains(o.1))
        .map(|o| o.1)
        .collect();
    let suffix = of(StrOp::Suffix);
    let fixed = prefix.chars().count() + middle.chars().count() + suffix.chars().count();
    let target = match length {
        Some(n) if (0..=MAX_LEN).contains(&n) => n as usize,
        Some(_) => return None,
        None => fixed,
    };
    let pad = target.saturating_sub(fixed);
    let plain = |extra: usize| format!("{prefix}{middle}{}{suffix}", filler(pad + extra));
    [
        plain(0),
        format!("{prefix}{middle}{}{suffix}", "a".repeat(pad)),
        format!("{prefix}{middle}{}{suffix}", "z".repeat(pad)),
        plain(1),
        plain(5),
    ]
    .into_iter()
    .find(fits)
}

/// Fourier–Motzkin over the rationals, tightened for integer variables.
fn linear(rows: Vec<Lin>, ints: &BTreeSet<String>) -> Verdict {
    let mut system = Vec::new();
    for row in rows {
        if row.cmp == Cmp::Eq {
            system.push(Lin {
                cmp: Cmp::Le,
                ..flip(row.clone())
            });
        }
        system.push(Lin {
            cmp: if row.cmp == Cmp::Lt { Cmp::Lt } else { Cmp::Le },
            ..row
        });
    }
    let mut stages: Vec<(String, Vec<Lin>)> = Vec::new();
    loop {
        let mut kept = Vec::new();
        for row in system {
            let Some(row) = tighten(row, ints) else {
                return Verdict::Unknown;
            };
            if !row.terms.is_empty() {
                kept.push(row);
            } else if row.constant > 0 || (row.cmp == Cmp::Lt && row.constant == 0) {
                return Verdict::Unsat;
            }
        }
        let Some(var) = kept.first().and_then(|r| r.terms.keys().next().cloned()) else {
            break;
        };
        let (with, mut rest): (Vec<Lin>, Vec<Lin>) =
            kept.into_iter().partition(|r| r.terms.contains_key(&var));
        for upper in with.iter().filter(|r| r.terms[&var] > 0) {
            for lower in with.iter().filter(|r| r.terms[&var] < 0) {
                let Some(row) = combine(upper, lower, &var) else {
                    return Verdict::Unknown;
                };
                rest.push(row);
                if rest.len() > MAX_ROWS {
                    return Verdict::Unknown;
                }
            }
        }
        stages.push((var, with));
        system = rest;
    }
    // back-substitute, choosing the integer closest to zero
    let mut model: BTreeMap<String, i128> = BTreeMap::new();
    for (var, rows) in stages.iter().rev() {
        let (mut lo, mut hi) = (i128::MIN / 4, i128::MAX / 4);
        for row in rows {
            let a = row.terms[var];
            let mut rest = row.constant;
            for (v, c) in &row.terms {
                if v != var {
                    let value = model.get(v).copied().unwrap_or(0);
                    let Some(next) = c.checked_mul(value).and_then(|p| rest.checked_add(p)) else {
                        return Verdict::Unknown;
                    };
                    rest = next;
                }
            }
            // a·x + rest ≤ 0 (or < 0)
            let slack = -rest - i128::from(row.cmp == Cmp::Lt);
            if a > 0 {
                hi = hi.min(slack.div_euclid(a));
            } else {
                lo = lo.max(-(slack.div_euclid(-a)));
            }
        }
        if lo > hi {
            return Verdict::Unknown;
        }
        model.insert(var.clone(), 0.clamp(lo, hi));
    }
    Verdict::Sat(model.into_iter().map(|(v, n)| (v, Value::Int(n))).collect())
}

fn gcd(a: i128, b: i128) -> i128 {
    if b == 0 {
        a.abs()
    } else {
        gcd(b, a % b)
    }
}

fn tighten(mut row: Lin, ints: &BTreeSet<String>) -> Option<Lin> {
    row.terms.retain(|_, c| *c != 0);
    if row.terms.is_empty() || !row.terms.keys().all(|v| ints.contains(v)) {
        return Some(row);
    }
    if row.cmp == Cmp::Lt {
        row.constant = row.constant.checked_add(1)?;
        row.cmp = Cmp::Le;
    }
    let g = row.terms.values().fold(0, |g, &c| gcd(g, c));
    if g > 1 {
        row.terms.values_mut().for_each(|c| *c /= g);
        // Σ(a/g)x ≤ floor(-k/g)
        row.constant = -(row.constant.checked_neg()?.div_euclid(g));
    }
    Some(row)
}

fn combine(upper: &Lin, lower: &Lin, var: &str) -> Option<Lin> {
    let (a, b) = (upper.terms[var], lower.terms[var].checked_neg()?);
    let mut terms: BTreeMap<String, i128> = BTreeMap::new();
    for (row, factor) in [(upper, b), (lower, a)] {
        for (v, c) in &row.terms {
            if v != var {
                let slot = terms.entry(v.clone()).or_default();
                *slot = slot.checked_add(c.checked_mul(factor)?)?;
            }
        }
    }
    Some(Lin {
        terms,
        constant: upper
            .constant
            .checked_mul(b)?
            .checked_add(lower.constant.checked_mul(a)?)?,
        cmp: if upper.cmp == Cmp::Lt || lower.cmp == Cmp::Lt {
            Cmp::Lt
        } else {
            Cmp::Le
        },
    })
}
