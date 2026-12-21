use std::collections::HashMap;

pub fn lcs_pairs<A, B>(left: &[A], right: &[B], same: impl Fn(&A, &B) -> bool) -> Vec<(usize, usize)> {
    let rows = left.len();
    let columns = right.len();
    let width = columns + 1;
    let mut table = vec![0u32; (rows + 1) * width];
    let at = |row: usize, column: usize| row * width + column;
    let mut matches = vec![false; rows * columns];
    for row in (0..rows).rev() {
        for column in (0..columns).rev() {
            let equal = same(&left[row], &right[column]);
            matches[row * columns + column] = equal;
            table[at(row, column)] = if equal {
                table[at(row + 1, column + 1)] + 1
            } else {
                table[at(row + 1, column)].max(table[at(row, column + 1)])
            };
        }
    }
    let mut out = Vec::new();
    let (mut row, mut column) = (0, 0);
    while row < rows && column < columns {
        if matches[row * columns + column] && table[at(row, column)] == table[at(row + 1, column + 1)] + 1 {
            out.push((row, column));
            row += 1;
            column += 1;
        } else if table[at(row + 1, column)] >= table[at(row, column + 1)] {
            row += 1;
        } else {
            column += 1;
        }
    }
    out
}

fn longest_match(
    left: &[char],
    right: &[char],
    positions: &HashMap<char, Vec<usize>>,
    bounds: (usize, usize, usize, usize),
) -> (usize, usize, usize) {
    let (left_low, left_high, right_low, right_high) = bounds;
    let (mut best_left, mut best_right, mut best_size) = (left_low, right_low, 0);
    let mut lengths: HashMap<usize, usize> = HashMap::new();
    for (index, ch) in left.iter().enumerate().take(left_high).skip(left_low) {
        let mut next: HashMap<usize, usize> = HashMap::new();
        if let Some(found) = positions.get(ch) {
            for &position in found {
                if position < right_low {
                    continue;
                }
                if position >= right_high {
                    break;
                }
                let size = position.checked_sub(1).and_then(|previous| lengths.get(&previous)).copied().unwrap_or(0) + 1;
                next.insert(position, size);
                if size > best_size {
                    best_left = index + 1 - size;
                    best_right = position + 1 - size;
                    best_size = size;
                }
            }
        }
        lengths = next;
    }
    while best_left > left_low && best_right > right_low && left[best_left - 1] == right[best_right - 1] {
        best_left -= 1;
        best_right -= 1;
        best_size += 1;
    }
    while best_left + best_size < left_high
        && best_right + best_size < right_high
        && left[best_left + best_size] == right[best_right + best_size]
    {
        best_size += 1;
    }
    (best_left, best_right, best_size)
}

pub fn similarity(left: &str, right: &str) -> f64 {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let total = left.len() + right.len();
    if total == 0 {
        return 1.0;
    }
    let mut positions: HashMap<char, Vec<usize>> = HashMap::new();
    for (index, ch) in right.iter().enumerate() {
        positions.entry(*ch).or_default().push(index);
    }
    let mut matched = 0usize;
    let mut queue = vec![(0, left.len(), 0, right.len())];
    while let Some(bounds) = queue.pop() {
        let (left_low, left_high, right_low, right_high) = bounds;
        let (found_left, found_right, size) = longest_match(&left, &right, &positions, bounds);
        if size == 0 {
            continue;
        }
        matched += size;
        if left_low < found_left && right_low < found_right {
            queue.push((left_low, found_left, right_low, found_right));
        }
        if found_left + size < left_high && found_right + size < right_high {
            queue.push((found_left + size, left_high, found_right + size, right_high));
        }
    }
    2.0 * matched as f64 / total as f64
}
