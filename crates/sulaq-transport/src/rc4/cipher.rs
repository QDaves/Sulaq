#[derive(Clone)]
pub struct Rc4 {
    sbox: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn from_key(key: &[u8]) -> Self {
        let mut sbox = [0u8; 256];
        for (idx, slot) in sbox.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j: u8 = 0;
        if !key.is_empty() {
            for i in 0..256 {
                j = j.wrapping_add(sbox[i]).wrapping_add(key[i % key.len()]);
                sbox.swap(i, j as usize);
            }
        }
        Self { sbox, i: 0, j: 0 }
    }

    pub fn from_state(sbox: [u8; 256], i: u8, j: u8) -> Self {
        Self { sbox, i, j }
    }

    pub fn state(&self) -> (&[u8; 256], u8, u8) {
        (&self.sbox, self.i, self.j)
    }

    pub fn apply_in_place(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            let si = self.sbox[self.i as usize];
            self.j = self.j.wrapping_add(si);
            let sj = self.sbox[self.j as usize];
            self.sbox[self.i as usize] = sj;
            self.sbox[self.j as usize] = si;
            let k = self.sbox[si.wrapping_add(sj) as usize];
            *byte ^= k;
        }
    }

    pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        self.apply_in_place(&mut out);
        out
    }

    pub fn undo(&mut self, count: usize) {
        for _ in 0..count {
            let si = self.sbox[self.i as usize];
            let sj = self.sbox[self.j as usize];
            self.sbox[self.i as usize] = sj;
            self.sbox[self.j as usize] = si;
            self.j = self.j.wrapping_sub(self.sbox[self.i as usize]);
            self.i = self.i.wrapping_sub(1);
        }
    }

    pub fn could_be_fresh(&self) -> bool {
        self.i == 0 && self.j == 0
    }
}
