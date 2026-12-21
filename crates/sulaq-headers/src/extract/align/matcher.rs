use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub left: usize,
    pub right: usize,
    pub size: usize,
}

pub fn blocks<T: Eq + Hash + Copy>(left: &[T], right: &[T]) -> Vec<Block> {
    let mut positions: HashMap<T, Vec<usize>> = HashMap::new();
    for (slot, item) in right.iter().enumerate() {
        positions.entry(*item).or_default().push(slot);
    }
    let mut found = Vec::new();
    let mut queue = vec![(0, left.len(), 0, right.len())];
    let mut lengths: HashMap<usize, usize> = HashMap::new();
    let mut next: HashMap<usize, usize> = HashMap::new();
    while let Some((left_low, left_high, right_low, right_high)) = queue.pop() {
        let (mut best_left, mut best_right, mut best_size) = (left_low, right_low, 0);
        lengths.clear();
        for (index, item) in left.iter().enumerate().take(left_high).skip(left_low) {
            next.clear();
            if let Some(slots) = positions.get(item) {
                for &slot in slots {
                    if slot < right_low {
                        continue;
                    }
                    if slot >= right_high {
                        break;
                    }
                    let size = slot.checked_sub(1).and_then(|before| lengths.get(&before)).copied().unwrap_or(0) + 1;
                    next.insert(slot, size);
                    if size > best_size {
                        best_left = index + 1 - size;
                        best_right = slot + 1 - size;
                        best_size = size;
                    }
                }
            }
            std::mem::swap(&mut lengths, &mut next);
        }
        if best_size > 0 {
            found.push(Block { left: best_left, right: best_right, size: best_size });
            if left_low < best_left && right_low < best_right {
                queue.push((left_low, best_left, right_low, best_right));
            }
            if best_left + best_size < left_high && best_right + best_size < right_high {
                queue.push((best_left + best_size, left_high, best_right + best_size, right_high));
            }
        }
    }
    found.sort_by_key(|block| (block.left, block.right));
    let mut merged: Vec<Block> = Vec::with_capacity(found.len());
    for block in found {
        if let Some(last) = merged.last_mut()
            && last.left + last.size == block.left
            && last.right + last.size == block.right
        {
            last.size += block.size;
            continue;
        }
        merged.push(block);
    }
    merged
}

pub fn ratio<T: Eq + Hash + Copy>(left: &[T], right: &[T]) -> f64 {
    let total = left.len() + right.len();
    if total == 0 {
        return 1.0;
    }
    let matched: usize = blocks(left, right).iter().map(|block| block.size).sum();
    2.0 * matched as f64 / total as f64
}
