use serde::{Deserialize, Serialize};

/// Connected-component bounding box of changed pixels in image coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffBoundingBox {
    /// Leftmost X coordinate (inclusive).
    pub x: u32,
    /// Topmost Y coordinate (inclusive).
    pub y: u32,
    /// Width of the bounding box in pixels.
    pub width: u32,
    /// Height of the bounding box in pixels.
    pub height: u32,
    /// Total changed pixels contained within this connected component.
    pub changed_pixels: u64,
}

impl DiffBoundingBox {
    /// Returns the rectangular area `width * height` of the bounding box.
    #[inline]
    pub fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

struct Dsu {
    parent: Vec<u32>,
    min_x: Vec<u32>,
    max_x: Vec<u32>, // exclusive
    min_y: Vec<u32>,
    max_y: Vec<u32>, // inclusive
    px_cnt: Vec<u64>,
}

impl Dsu {
    fn find(&mut self, mut x: u32) -> u32 {
        while self.parent[x as usize] != x {
            let p = self.parent[x as usize];
            self.parent[x as usize] = self.parent[p as usize];
            x = p;
        }
        x
    }

    fn union(&mut self, a: u32, b: u32) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        let (keep, drop) = if ra < rb { (ra, rb) } else { (rb, ra) };
        let k = keep as usize;
        let d = drop as usize;
        self.parent[d] = keep;
        if self.min_x[d] < self.min_x[k] {
            self.min_x[k] = self.min_x[d];
        }
        if self.max_x[d] > self.max_x[k] {
            self.max_x[k] = self.max_x[d];
        }
        if self.min_y[d] < self.min_y[k] {
            self.min_y[k] = self.min_y[d];
        }
        if self.max_y[d] > self.max_y[k] {
            self.max_y[k] = self.max_y[d];
        }
        self.px_cnt[k] += self.px_cnt[d];
    }
}

/// Groups per-row half-open diff pixel runs `[x0, x1)` (packed flat with per-row offsets)
/// into 8-connected bounding boxes using Disjoint-Set Union, sorted by area descending.
pub(crate) fn runs_to_bboxes(
    row_ranges: &[(usize, usize)],
    flat_runs: &[(u32, u32)],
) -> Vec<DiffBoundingBox> {
    let total_runs = flat_runs.len();
    if total_runs == 0 {
        return Vec::new();
    }
    let mut dsu = Dsu {
        parent: Vec::with_capacity(total_runs),
        min_x: Vec::with_capacity(total_runs),
        max_x: Vec::with_capacity(total_runs),
        min_y: Vec::with_capacity(total_runs),
        max_y: Vec::with_capacity(total_runs),
        px_cnt: Vec::with_capacity(total_runs),
    };
    for (y, &(start, end)) in row_ranges.iter().enumerate() {
        for &(x0, x1) in &flat_runs[start..end] {
            let id = dsu.parent.len() as u32;
            dsu.parent.push(id);
            dsu.min_x.push(x0);
            dsu.max_x.push(x1);
            dsu.min_y.push(y as u32);
            dsu.max_y.push(y as u32);
            dsu.px_cnt.push(u64::from(x1 - x0));
        }
    }
    for y in 1..row_ranges.len() {
        let (pstart, pend) = row_ranges[y - 1];
        let (cstart, cend) = row_ranges[y];
        if pstart == pend || cstart == cend {
            continue;
        }
        let prev = &flat_runs[pstart..pend];
        let cur = &flat_runs[cstart..cend];
        let pbase = pstart as u32;
        let cbase = cstart as u32;
        let mut i = 0usize;
        let mut j = 0usize;
        while i < prev.len() && j < cur.len() {
            let (px0, px1) = prev[i];
            let (cx0, cx1) = cur[j];
            if cx0 <= px1 && px0 <= cx1 {
                dsu.union(pbase + i as u32, cbase + j as u32);
            }
            if px1 <= cx1 {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    let mut bboxes = Vec::new();
    for id in 0..total_runs {
        if dsu.parent[id] == id as u32 {
            let x = dsu.min_x[id];
            let y = dsu.min_y[id];
            let width = dsu.max_x[id] - x;
            let height = dsu.max_y[id] - y + 1;
            bboxes.push(DiffBoundingBox {
                x,
                y,
                width,
                height,
                changed_pixels: dsu.px_cnt[id],
            });
        }
    }
    bboxes.sort_by(|a, b| {
        b.area()
            .cmp(&a.area())
            .then_with(|| b.changed_pixels.cmp(&a.changed_pixels))
            .then_with(|| a.y.cmp(&b.y))
            .then_with(|| a.x.cmp(&b.x))
    });
    bboxes
}
