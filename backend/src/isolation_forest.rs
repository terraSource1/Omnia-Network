// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Isolation Forest with the algorithm of scikit-learn's `IsolationForest` (the one
//! src/core/anomaly_detector.py trains): `max_samples="auto"` (at most 256 rows drawn
//! without replacement per tree), trees as deep as `ceil(log2(max_samples))`, a random
//! non-constant feature and a uniform threshold per split, path length plus the average
//! path length of the leaf, and `offset_` at the `contamination` percentile of the
//! training scores. Inputs are rounded to f32 like scikit-learn's input validation.
//!
//! The random numbers come from a seeded SplitMix64, not from NumPy's Mersenne Twister,
//! so the trees (and the scores) are not those of scikit-learn with `random_state=42`;
//! they are deterministic, and clear inliers and outliers get the same labels (ADR-005).

/// Features closer than this are constant for the splitter (scikit-learn's FEATURE_THRESHOLD).
const FEATURE_THRESHOLD: f64 = 1e-7;
const EULER_GAMMA: f64 = 0.577_215_664_901_532_9;
const MAX_SAMPLES: usize = 256;

/// SplitMix64: small, seedable and the same on every platform.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in [0, 1).
    fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in [0, n).
    fn below(&mut self, n: usize) -> usize {
        (self.uniform() * n as f64) as usize % n.max(1)
    }
}

enum Node {
    Leaf { size: usize, depth: usize },
    Split { feature: usize, threshold: f64, left: usize, right: usize },
}

struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    fn grow(rows: &[Vec<f64>], indices: Vec<usize>, max_depth: usize, rng: &mut Rng) -> Self {
        let mut tree = Tree { nodes: Vec::new() };
        tree.build(rows, indices, 0, max_depth, rng);
        tree
    }

    fn build(&mut self, rows: &[Vec<f64>], indices: Vec<usize>, depth: usize, max_depth: usize, rng: &mut Rng) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node::Leaf { size: indices.len(), depth });
        if indices.len() < 2 || depth >= max_depth {
            return id;
        }
        let Some((feature, threshold)) = random_split(rows, &indices, rng) else {
            return id;
        };
        let (left, right): (Vec<usize>, Vec<usize>) = indices.into_iter().partition(|&i| rows[i][feature] <= threshold);
        let left = self.build(rows, left, depth + 1, max_depth, rng);
        let right = self.build(rows, right, depth + 1, max_depth, rng);
        self.nodes[id] = Node::Split { feature, threshold, left, right };
        id
    }

    /// Depth of the leaf `x` falls in, plus the average path length of its training rows.
    fn path_length(&self, x: &[f64]) -> f64 {
        let mut id = 0;
        loop {
            match self.nodes[id] {
                Node::Split { feature, threshold, left, right } => id = if x[feature] <= threshold { left } else { right },
                Node::Leaf { size, depth } => return depth as f64 + average_path_length(size),
            }
        }
    }
}

/// A random feature that is not constant among `indices`, and a threshold drawn uniformly
/// between its minimum and maximum; `None` when every feature is constant.
fn random_split(rows: &[Vec<f64>], indices: &[usize], rng: &mut Rng) -> Option<(usize, f64)> {
    let mut features: Vec<usize> = (0..rows[indices[0]].len()).collect();
    while !features.is_empty() {
        let feature = features.swap_remove(rng.below(features.len()));
        let (min, max) = indices.iter().fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), &i| (lo.min(rows[i][feature]), hi.max(rows[i][feature])));
        if max <= min + FEATURE_THRESHOLD {
            continue;
        }
        let threshold = min + (max - min) * rng.uniform();
        return Some((feature, if threshold >= max { min } else { threshold }));
    }
    None
}

/// Average path length of an unsuccessful search in a binary tree of `n` rows.
fn average_path_length(n: usize) -> f64 {
    match n {
        0 | 1 => 0.0,
        2 => 1.0,
        _ => {
            let n = n as f64;
            2.0 * ((n - 1.0).ln() + EULER_GAMMA) - 2.0 * (n - 1.0) / n
        }
    }
}

/// `np.percentile(values, q)` with linear interpolation.
fn percentile(values: &mut [f64], q: f64) -> f64 {
    values.sort_by(f64::total_cmp);
    let position = q / 100.0 * (values.len() - 1) as f64;
    let (lo, frac) = (position.floor() as usize, position.fract());
    let hi = (lo + 1).min(values.len() - 1);
    values[lo] + (values[hi] - values[lo]) * frac
}

fn as_f32(row: &[f64]) -> Vec<f64> {
    row.iter().map(|&v| v as f32 as f64).collect()
}

pub struct IsolationForest {
    trees: Vec<Tree>,
    max_samples: usize,
    offset: f64,
}

impl IsolationForest {
    /// Fits `n_estimators` trees on `rows` (all of the same length, at least one).
    pub fn fit(rows: &[Vec<f64>], n_estimators: usize, contamination: f64, seed: u64) -> Self {
        let rows: Vec<Vec<f64>> = rows.iter().map(|r| as_f32(r)).collect();
        let mut rng = Rng(seed);
        let max_samples = rows.len().min(MAX_SAMPLES);
        let max_depth = (max_samples.max(2) as f64).log2().ceil() as usize;
        let trees = (0..n_estimators)
            .map(|_| {
                // a partial Fisher-Yates shuffle: max_samples distinct rows
                let mut pool: Vec<usize> = (0..rows.len()).collect();
                for i in 0..max_samples {
                    let j = i + rng.below(pool.len() - i);
                    pool.swap(i, j);
                }
                pool.truncate(max_samples);
                Tree::grow(&rows, pool, max_depth, &mut rng)
            })
            .collect();
        let mut forest = IsolationForest { trees, max_samples, offset: 0.0 };
        let mut scores: Vec<f64> = rows.iter().map(|r| forest.raw_score(r)).collect();
        forest.offset = percentile(&mut scores, 100.0 * contamination);
        forest
    }

    fn raw_score(&self, x: &[f64]) -> f64 {
        let denominator = self.trees.len() as f64 * average_path_length(self.max_samples);
        let depths: f64 = self.trees.iter().map(|t| t.path_length(x)).sum();
        let ratio = if denominator != 0.0 { depths / denominator } else { 1.0 };
        -(2f64.powf(-ratio))
    }

    /// `score_samples`: the opposite of the anomaly score, lower is more abnormal.
    pub fn score_samples(&self, x: &[f64]) -> f64 {
        self.raw_score(&as_f32(x))
    }

    /// `decision_function`: negative for outliers.
    pub fn decision_function(&self, x: &[f64]) -> f64 {
        self.score_samples(x) - self.offset
    }

    /// `predict`: -1 for an outlier, 1 for an inlier.
    pub fn predict(&self, x: &[f64]) -> i32 {
        if self.decision_function(x) < 0.0 { -1 } else { 1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Latency, jitter, loss, drops, probes and hour of 40 healthy devices.
    fn baseline() -> Vec<Vec<f64>> {
        (0..40).map(|i| vec![5.0 + (i % 10) as f64 * 2.5, (i % 4) as f64, 0.0, 0.0, 0.0, 10.5]).collect()
    }

    #[test]
    fn average_path_length_matches_scikit_learn() {
        // values of sklearn.ensemble._iforest._average_path_length
        assert_eq!(average_path_length(1), 0.0);
        assert_eq!(average_path_length(2), 1.0);
        assert!((average_path_length(20) - 5.143_309_288_135_946).abs() < 1e-9);
        assert!((average_path_length(256) - 10.244_770_920_119_917).abs() < 1e-9);
    }

    #[test]
    fn percentile_interpolates_like_numpy() {
        // np.percentile([1, 2, 3, 4], 3) == 1.09
        assert!((percentile(&mut [4.0, 1.0, 3.0, 2.0], 3.0) - 1.09).abs() < 1e-12);
    }

    #[test]
    fn same_seed_same_forest() {
        let a = IsolationForest::fit(&baseline(), 100, 0.03, 42);
        let b = IsolationForest::fit(&baseline(), 100, 0.03, 42);
        let probe = [180.0, 120.0, 0.0, 0.0, 0.0, 10.5];
        assert_eq!(a.score_samples(&probe), b.score_samples(&probe));
    }

    #[test]
    fn labels_agree_with_scikit_learn_on_clear_cases() {
        // IsolationForest(n_estimators=100, contamination=0.03, random_state=42) fitted on
        // baseline(), scikit-learn 1.9: decision_function 0.098 for a typical device and
        // -0.0009 for the two far-off ones; 0.101 for packet loss and drops, which are
        // constant in the training rows, so no tree splits on them (the detector's fixed
        // thresholds catch those)
        let forest = IsolationForest::fit(&baseline(), 100, 0.03, 42);
        for inlier in [[12.5, 1.0, 0.0, 0.0, 0.0, 10.5], [15.0, 1.0, 100.0, 3.0, 0.0, 10.5]] {
            assert_eq!(forest.predict(&inlier), 1, "{inlier:?}");
            assert!(forest.decision_function(&inlier) > 0.05, "{inlier:?}");
        }
        for outlier in [[450.0, 400.0, 0.0, 0.0, 0.0, 10.5], [90.0, 80.0, 0.0, 0.0, 0.0, 3.0]] {
            assert!(forest.decision_function(&outlier) < 0.05, "{outlier:?}");
        }
        let inlier = forest.score_samples(&[12.5, 1.0, 0.0, 0.0, 0.0, 10.5]);
        assert!((-1.0..0.0).contains(&inlier));
        assert!(forest.score_samples(&[450.0, 400.0, 0.0, 0.0, 0.0, 10.5]) < inlier);
    }

    #[test]
    fn identical_rows_score_one_half() {
        let rows = vec![vec![1.0, 2.0]; 20];
        let forest = IsolationForest::fit(&rows, 10, 0.03, 42);
        assert_eq!(forest.score_samples(&[1.0, 2.0]), -0.5);
        assert_eq!(forest.predict(&[1.0, 2.0]), 1);
    }
}
