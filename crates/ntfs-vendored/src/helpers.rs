// Copyright 2021 Colin Finck <colin@reactos.org>
// SPDX-License-Identifier: MIT OR Apache-2.0

macro_rules! iter_try {
    ($e:expr) => {
        match $e {
            Ok(x) => x,
            Err(e) => return Some(Err(e.into())),
        }
    };
}

#[cfg(test)]
pub mod tests {
    use std::fs::File;
    use std::io::{Cursor, Read};

    /// Loads the optional upstream NTFS corpus fixture when it is present.
    ///
    /// The vendored source archive does not ship that binary image, so callers
    /// must return early when the local upstream fixture is unavailable.
    pub fn testfs1() -> Option<Cursor<Vec<u8>>> {
        let mut buffer = Vec::new();
        File::open("testdata/testfs1")
            .ok()?
            .read_to_end(&mut buffer)
            .ok()?;
        Some(Cursor::new(buffer))
    }
}
