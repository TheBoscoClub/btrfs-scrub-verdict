//! `DEV_REPLACE` item: btrfs's own durable record of the most recent `btrfs replace`.
//!
//! The item is `(0, BTRFS_DEV_REPLACE_KEY=250, 0)` in the dev tree (tree 4); layout is `struct btrfs_dev_replace_item`
//! in `kernel-shared/uapi/btrfs_tree.h` (packed, little-endian): nine 8-byte fields = **72 bytes** (measured from the
//! header with a C `sizeof`). The item "grows at the end", so any length >= 72 is
//! accepted and only the known prefix is read.
//!
//! It describes only the MOST RECENT replace. A later replace of another devid overwrites it, so this is a clock-based
//! BACKSTOP for a lost ledger, not the attribution rule.
#![forbid(unsafe_code)]

/// Minimum length of a `btrfs_dev_replace_item`.
pub const ITEM_MIN_LEN: usize = 72;

/// Size of `struct btrfs_ioctl_search_header` (transid, objectid, offset: u64; type, len: u32).
pub const SEARCH_HEADER_LEN: usize = 32;

/// What the dev tree says about the most recent replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplaceInfo {
    /// The source (old) device's devid: the target takes it over when the replace finishes.
    pub src_devid: u64,
    pub replace_state: u64,
    /// Unix seconds the replace started.
    pub time_started: u64,
    /// Unix seconds it stopped; 0 while running or never stopped.
    pub time_stopped: u64,
}

/// What the reader knows about replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplaceStatus {
    /// The tree was searched. `None` = no replace item exists (no replace was ever recorded).
    Known(Option<ReplaceInfo>),
    /// The search failed; attribution fails closed.
    Unreadable,
}

/// Why an item or a search result buffer could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// The item is shorter than [`ITEM_MIN_LEN`].
    ItemTooShort(usize),
    /// A search header or item runs past the end of the buffer.
    BufferTooShort,
}

fn le64(bytes: &[u8], at: usize) -> u64 {
    let mut b = [0_u8; 8];
    b.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(b)
}

/// Decode a `btrfs_dev_replace_item` from its raw (little-endian) bytes.
///
/// # Errors
/// [`DecodeError::ItemTooShort`] when fewer than 72 bytes are given.
pub fn decode_dev_replace_item(item: &[u8]) -> Result<ReplaceInfo, DecodeError> {
    if item.len() < ITEM_MIN_LEN {
        return Err(DecodeError::ItemTooShort(item.len()));
    }
    Ok(ReplaceInfo {
        src_devid: le64(item, 0),
        // cursor_left @8, cursor_right @16, cont_reading_from_srcdev_mode @24 are not needed.
        replace_state: le64(item, 32),
        time_started: le64(item, 40),
        time_stopped: le64(item, 48),
    })
}

/// One item returned by `BTRFS_IOC_TREE_SEARCH_V2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchItem {
    pub objectid: u64,
    pub item_type: u32,
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Walk the result buffer of a tree search: `nr_items` repetitions of a 32-byte header followed by `len` bytes.
///
/// # Errors
/// [`DecodeError::BufferTooShort`] if any header or body runs past `buf`.
pub fn parse_search_buffer(buf: &[u8], nr_items: u32) -> Result<Vec<SearchItem>, DecodeError> {
    let mut items = Vec::new();
    let mut pos = 0_usize;
    for _ in 0..nr_items {
        let hdr_end = pos
            .checked_add(SEARCH_HEADER_LEN)
            .ok_or(DecodeError::BufferTooShort)?;
        if hdr_end > buf.len() {
            return Err(DecodeError::BufferTooShort);
        }
        let objectid = le64(buf, pos + 8);
        let offset = le64(buf, pos + 16);
        let item_type =
            u32::from_le_bytes([buf[pos + 24], buf[pos + 25], buf[pos + 26], buf[pos + 27]]);
        let len = u32::from_le_bytes([buf[pos + 28], buf[pos + 29], buf[pos + 30], buf[pos + 31]]);
        let body_end = hdr_end
            .checked_add(usize::try_from(len).map_err(|_| DecodeError::BufferTooShort)?)
            .ok_or(DecodeError::BufferTooShort)?;
        if body_end > buf.len() {
            return Err(DecodeError::BufferTooShort);
        }
        items.push(SearchItem {
            objectid,
            item_type,
            offset,
            data: buf[hdr_end..body_end].to_vec(),
        });
        pos = body_end;
    }
    Ok(items)
}

/// Turn a tree-search result into a [`ReplaceStatus`]. Zero items = no replace was ever recorded.
#[must_use]
pub fn status_from_search(buf: &[u8], nr_items: u32) -> ReplaceStatus {
    let Ok(items) = parse_search_buffer(buf, nr_items) else {
        return ReplaceStatus::Unreadable;
    };
    let mut found = items
        .iter()
        .filter(|i| i.objectid == 0 && i.item_type == 250 && i.offset == 0);
    match (found.next(), found.next()) {
        (None, _) => ReplaceStatus::Known(None),
        (Some(item), None) => match decode_dev_replace_item(&item.data) {
            Ok(info) => ReplaceStatus::Known(Some(info)),
            Err(_) => ReplaceStatus::Unreadable,
        },
        (Some(_), Some(_)) => ReplaceStatus::Unreadable, // the key is unique; two means the buffer is not what we asked for
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build an item the way the kernel lays it out: nine little-endian u64s.
    pub(crate) fn item_bytes(src: u64, state: u64, started: u64, stopped: u64) -> Vec<u8> {
        let fields = [src, 11, 22, 1, state, started, stopped, 3, 4];
        fields.iter().flat_map(|f| f.to_le_bytes()).collect()
    }

    /// A search result buffer: header (transid, objectid, offset, type, len) + body.
    pub(crate) fn search_buf(objectid: u64, item_type: u32, offset: u64, body: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&7_u64.to_le_bytes());
        b.extend_from_slice(&objectid.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&item_type.to_le_bytes());
        b.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
        b.extend_from_slice(body);
        b
    }

    #[test]
    fn item_is_72_bytes_not_80() {
        assert_eq!(item_bytes(1, 2, 3, 4).len(), ITEM_MIN_LEN);
    }

    #[test]
    fn decodes_each_field_from_its_offset() {
        let info =
            decode_dev_replace_item(&item_bytes(5, 6, 1_790_000_000, 1_790_000_900)).unwrap();
        assert_eq!(
            info,
            ReplaceInfo {
                src_devid: 5,
                replace_state: 6,
                time_started: 1_790_000_000,
                time_stopped: 1_790_000_900
            }
        );
    }

    #[test]
    fn decodes_little_endian_not_big() {
        let mut b = item_bytes(0, 0, 0, 0);
        b[0] = 0x01;
        b[1] = 0x02; // 0x0201 little-endian = 513
        assert_eq!(decode_dev_replace_item(&b).unwrap().src_devid, 513);
    }

    #[test]
    fn longer_item_is_accepted_shorter_is_not() {
        let mut b = item_bytes(9, 0, 0, 0);
        b.extend_from_slice(&[0xff; 8]);
        assert_eq!(decode_dev_replace_item(&b).unwrap().src_devid, 9);
        assert_eq!(
            decode_dev_replace_item(&b[..71]),
            Err(DecodeError::ItemTooShort(71))
        );
        assert_eq!(
            decode_dev_replace_item(&[]),
            Err(DecodeError::ItemTooShort(0))
        );
        assert!(decode_dev_replace_item(&b[..72]).is_ok());
    }

    #[test]
    fn search_buffer_walks_multiple_items() {
        let mut buf = search_buf(0, 250, 0, &[1, 2, 3]);
        buf.extend(search_buf(5, 7, 9, &[]));
        let items = parse_search_buffer(&buf, 2).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0],
            SearchItem {
                objectid: 0,
                item_type: 250,
                offset: 0,
                data: vec![1, 2, 3]
            }
        );
        assert_eq!(
            items[1],
            SearchItem {
                objectid: 5,
                item_type: 7,
                offset: 9,
                data: vec![]
            }
        );
    }

    #[test]
    fn search_buffer_rejects_overruns() {
        let buf = search_buf(0, 250, 0, &[1, 2, 3]);
        assert_eq!(
            parse_search_buffer(&buf[..buf.len() - 1], 1),
            Err(DecodeError::BufferTooShort)
        );
        assert_eq!(
            parse_search_buffer(&buf[..31], 1),
            Err(DecodeError::BufferTooShort)
        );
        assert_eq!(
            parse_search_buffer(&buf, 2),
            Err(DecodeError::BufferTooShort)
        );
        assert_eq!(parse_search_buffer(&buf, 0).unwrap(), vec![]);
        // Exactly fitting is fine.
        assert!(parse_search_buffer(&buf, 1).is_ok());
        let mut hostile = buf.clone();
        hostile[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse_search_buffer(&hostile, 1),
            Err(DecodeError::BufferTooShort)
        );
    }

    #[test]
    fn status_zero_items_means_no_replace_ever() {
        assert_eq!(status_from_search(&[], 0), ReplaceStatus::Known(None));
    }

    #[test]
    fn status_decodes_the_replace_item() {
        let buf = search_buf(0, 250, 0, &item_bytes(2, 0, 100, 200));
        assert_eq!(
            status_from_search(&buf, 1),
            ReplaceStatus::Known(Some(ReplaceInfo {
                src_devid: 2,
                replace_state: 0,
                time_started: 100,
                time_stopped: 200
            }))
        );
    }

    #[test]
    fn status_fails_closed_on_garbage() {
        let short_item = search_buf(0, 250, 0, &[0; 10]);
        assert_eq!(
            status_from_search(&short_item, 1),
            ReplaceStatus::Unreadable
        );
        assert_eq!(
            status_from_search(&short_item[..5], 1),
            ReplaceStatus::Unreadable
        );
        let mut two = search_buf(0, 250, 0, &item_bytes(1, 0, 1, 2));
        two.extend(search_buf(0, 250, 0, &item_bytes(1, 0, 1, 2)));
        assert_eq!(status_from_search(&two, 2), ReplaceStatus::Unreadable);
    }

    #[test]
    fn status_ignores_items_with_a_different_key() {
        for (o, t, f) in [(1_u64, 250_u32, 0_u64), (0, 249, 0), (0, 250, 1)] {
            let buf = search_buf(o, t, f, &item_bytes(1, 0, 1, 2));
            assert_eq!(
                status_from_search(&buf, 1),
                ReplaceStatus::Known(None),
                "{o}/{t}/{f}"
            );
        }
    }
}
