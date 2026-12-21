const STATE: usize = 624;
const SHIFT: usize = 397;

pub struct Twister {
    state: [u32; STATE],
    index: usize,
}

impl Twister {
    pub fn seeded(seed: u32) -> Self {
        let mut twister = Self { state: [0; STATE], index: STATE };
        twister.init(19_650_218);
        let key = [seed];
        let (mut i, mut j) = (1usize, 0usize);
        for _ in 0..STATE.max(key.len()) {
            let previous = twister.state[i - 1];
            twister.state[i] = (twister.state[i] ^ (previous ^ (previous >> 30)).wrapping_mul(1_664_525))
                .wrapping_add(key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= STATE {
                twister.state[0] = twister.state[STATE - 1];
                i = 1;
            }
            if j >= key.len() {
                j = 0;
            }
        }
        for _ in 0..STATE - 1 {
            let previous = twister.state[i - 1];
            twister.state[i] = (twister.state[i] ^ (previous ^ (previous >> 30)).wrapping_mul(1_566_083_941))
                .wrapping_sub(i as u32);
            i += 1;
            if i >= STATE {
                twister.state[0] = twister.state[STATE - 1];
                i = 1;
            }
        }
        twister.state[0] = 0x8000_0000;
        twister
    }

    fn init(&mut self, seed: u32) {
        self.state[0] = seed;
        for index in 1..STATE {
            let previous = self.state[index - 1];
            self.state[index] = 1_812_433_253u32.wrapping_mul(previous ^ (previous >> 30)).wrapping_add(index as u32);
        }
        self.index = STATE;
    }

    fn next_word(&mut self) -> u32 {
        if self.index >= STATE {
            for index in 0..STATE {
                let mixed = (self.state[index] & 0x8000_0000) | (self.state[(index + 1) % STATE] & 0x7fff_ffff);
                let mut value = self.state[(index + SHIFT) % STATE] ^ (mixed >> 1);
                if mixed & 1 != 0 {
                    value ^= 0x9908_b0df;
                }
                self.state[index] = value;
            }
            self.index = 0;
        }
        let mut value = self.state[self.index];
        self.index += 1;
        value ^= value >> 11;
        value ^= (value << 7) & 0x9d2c_5680;
        value ^= (value << 15) & 0xefc6_0000;
        value ^ (value >> 18)
    }

    pub fn next_float(&mut self) -> f64 {
        let high = f64::from(self.next_word() >> 5);
        let low = f64::from(self.next_word() >> 6);
        (high * 67_108_864.0 + low) / 9_007_199_254_740_992.0
    }
}
