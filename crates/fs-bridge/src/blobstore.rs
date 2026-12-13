use std::sync::Arc;

use vault_core::{
    VaultError, VaultResult,
    cryfs::{BLOCK_ID_LEN, BlockId},
};

use crate::blockstore::CryFsBlockStore;

/// CryFS DataNode header: format_version(u16=0) + unused(u8=0) + depth(u8) + size(u32) = 8 bytes.
const NODE_HEADER_LEN: usize = 8;
const NODE_FORMAT_VERSION: u16 = 0;

/// CryFS-compatible tree-structured BlobStore built over fixed-size blocks.
/// Leaf nodes (`depth == 0`) store raw data bytes; inner nodes (`depth >= 1`) store child `BlockId`s.
/// All reads and writes stream block-by-block with O(1) RAM regardless of file size.
pub struct CryFsBlobStore {
    blocks: Arc<CryFsBlockStore>,
}

impl CryFsBlobStore {
    pub fn new(blocks: Arc<CryFsBlockStore>) -> Self {
        Self { blocks }
    }

    pub fn max_bytes_per_leaf(&self) -> usize {
        self.blocks.usable_block_size() - NODE_HEADER_LEN
    }

    pub fn max_children_per_inner(&self) -> usize {
        self.max_bytes_per_leaf() / BLOCK_ID_LEN
    }

    pub fn create_empty(&self) -> VaultResult<BlockId> {
        let id = BlockId::random();
        self.write_leaf(&id, &[])?;
        Ok(id)
    }

    pub fn create_with_id(&self, id: BlockId, data: &[u8]) -> VaultResult<()> {
        self.write_leaf(&id, &[])?;
        if !data.is_empty() {
            self.write_all(&id, data)?;
        }
        Ok(())
    }

    pub fn blob_size(&self, root_id: &BlockId) -> VaultResult<u64> {
        let raw = self.load_node_raw(root_id)?;
        let (depth, size) = parse_node_header(&raw)?;
        if depth == 0 {
            return Ok(size as u64);
        }
        let children = parse_inner_children(&raw, size as usize)?;
        if children.is_empty() {
            return Ok(0);
        }
        let leaves_per_full_child =
            (self.max_children_per_inner() as u64).pow((depth - 1) as u32);
        let full_children_bytes = (children.len() as u64 - 1)
            * leaves_per_full_child
            * (self.max_bytes_per_leaf() as u64);
        let last_child_bytes = self.blob_size(children.last().unwrap())?;
        Ok(full_children_bytes + last_child_bytes)
    }

    pub fn leaf_count(&self, root_id: &BlockId) -> VaultResult<u64> {
        let raw = self.load_node_raw(root_id)?;
        let (depth, size) = parse_node_header(&raw)?;
        if depth == 0 {
            return Ok(1);
        }
        let children = parse_inner_children(&raw, size as usize)?;
        if children.is_empty() {
            return Ok(0);
        }
        let leaves_per_full_child =
            (self.max_children_per_inner() as u64).pow((depth - 1) as u32);
        let last_leaves = self.leaf_count(children.last().unwrap())?;
        Ok((children.len() as u64 - 1) * leaves_per_full_child + last_leaves)
    }

    pub fn read_all(&self, root_id: &BlockId) -> VaultResult<Vec<u8>> {
        let total = self.blob_size(root_id)? as usize;
        let mut out = vec![0u8; total];
        if total > 0 {
            let n = self.read_at(root_id, 0, &mut out)?;
            out.truncate(n);
        }
        Ok(out)
    }

    pub fn read_at(&self, root_id: &BlockId, offset: u64, buf: &mut [u8]) -> VaultResult<usize> {
        let total = self.blob_size(root_id)?;
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let to_read = (buf.len() as u64).min(total - offset) as usize;
        let leaf_cap = self.max_bytes_per_leaf() as u64;

        let mut copied = 0usize;
        while copied < to_read {
            let pos = offset + copied as u64;
            let leaf_idx = pos / leaf_cap;
            let in_leaf = (pos % leaf_cap) as usize;
            let leaf_id = self.resolve_leaf(root_id, leaf_idx)?;
            let raw = self.load_node_raw(&leaf_id)?;
            let (depth, size) = parse_node_header(&raw)?;
            if depth != 0 {
                return Err(VaultError::Corrupted("expected leaf node".into()));
            }
            let payload = &raw[NODE_HEADER_LEN..NODE_HEADER_LEN + size as usize];
            if in_leaf >= payload.len() {
                break;
            }
            let chunk = (to_read - copied).min(payload.len() - in_leaf);
            buf[copied..copied + chunk].copy_from_slice(&payload[in_leaf..in_leaf + chunk]);
            copied += chunk;
        }
        Ok(copied)
    }

    pub fn write_all(&self, root_id: &BlockId, data: &[u8]) -> VaultResult<()> {
        let leaf_cap = self.max_bytes_per_leaf();
        self.remove_children_only(root_id)?;

        if data.len() <= leaf_cap {
            self.write_leaf(root_id, data)?;
            return Ok(());
        }

        let mut level_ids: Vec<BlockId> = Vec::new();
        for chunk in data.chunks(leaf_cap) {
            let id = BlockId::random();
            self.write_leaf(&id, chunk)?;
            level_ids.push(id);
        }

        let max_children = self.max_children_per_inner();
        let mut depth: u8 = 1;
        while level_ids.len() > max_children {
            let mut next_level = Vec::new();
            for group in level_ids.chunks(max_children) {
                let id = BlockId::random();
                self.write_inner(&id, depth, group)?;
                next_level.push(id);
            }
            level_ids = next_level;
            depth += 1;
        }
        self.write_inner(root_id, depth, &level_ids)?;
        Ok(())
    }

    /// Streaming O(1)-RAM random-access write. Writes leaf data directly without double-writing
    /// blocks and batches new leaves into inner nodes for high multi-GB copy throughput.
    pub fn write_at(&self, root_id: &BlockId, offset: u64, data: &[u8]) -> VaultResult<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let leaf_cap = self.max_bytes_per_leaf() as u64;
        let end = offset + data.len() as u64;
        let needed_leaves = ((end - 1) / leaf_cap) + 1;
        let mut cur_leaves = self.leaf_count(root_id)?;

        // Pad previous last leaf up to leaf_cap if we are growing past it
        if needed_leaves > cur_leaves && cur_leaves > 0 {
            let prev_last_id = self.resolve_leaf(root_id, cur_leaves - 1)?;
            let raw = self.load_node_raw(&prev_last_id)?;
            let (_d, sz) = parse_node_header(&raw)?;
            if (sz as u64) < leaf_cap {
                let mut padded = vec![0u8; leaf_cap as usize];
                padded[..sz as usize]
                    .copy_from_slice(&raw[NODE_HEADER_LEN..NODE_HEADER_LEN + sz as usize]);
                // If `data` also touches this previous last leaf, apply it right here (single write!)
                let leaf_start = (cur_leaves - 1) * leaf_cap;
                let leaf_end = leaf_start + leaf_cap;
                if offset < leaf_end && end > leaf_start {
                    let write_from = offset.max(leaf_start);
                    let write_to = end.min(leaf_end);
                    let dst_off = (write_from - leaf_start) as usize;
                    let src_off = (write_from - offset) as usize;
                    let len = (write_to - write_from) as usize;
                    padded[dst_off..dst_off + len].copy_from_slice(&data[src_off..src_off + len]);
                }
                self.write_leaf(&prev_last_id, &padded)?;
            }
        }

        // 1. Update any existing leaves touched by `offset..end` (excluding already-handled growth boundary)
        let existing_limit = cur_leaves.min(needed_leaves);
        let first_leaf = offset / leaf_cap;
        for leaf_idx in first_leaf..existing_limit {
            let leaf_start = leaf_idx * leaf_cap;
            let leaf_end = leaf_start + leaf_cap;
            let write_from = offset.max(leaf_start);
            let write_to = end.min(leaf_end);
            if write_from >= write_to {
                continue;
            }
            let in_leaf = (write_from - leaf_start) as usize;
            let src_off = (write_from - offset) as usize;
            let chunk = (write_to - write_from) as usize;

            let leaf_id = self.resolve_leaf(root_id, leaf_idx)?;
            if in_leaf == 0 && chunk == leaf_cap as usize {
                self.write_leaf(&leaf_id, &data[src_off..src_off + chunk])?;
            } else {
                let raw = self.load_node_raw(&leaf_id)?;
                let (_d, size) = parse_node_header(&raw)?;
                let new_len = (size as usize).max(in_leaf + chunk);
                let mut payload = vec![0u8; new_len];
                payload[..size as usize]
                    .copy_from_slice(&raw[NODE_HEADER_LEN..NODE_HEADER_LEN + size as usize]);
                payload[in_leaf..in_leaf + chunk]
                    .copy_from_slice(&data[src_off..src_off + chunk]);
                self.write_leaf(&leaf_id, &payload)?;
            }
        }

        // 2. Append any newly needed leaves WITH their real data directly (single write per leaf!)
        while cur_leaves < needed_leaves {
            let leaf_idx = cur_leaves;
            let leaf_start = leaf_idx * leaf_cap;
            let leaf_end = leaf_start + leaf_cap;
            let is_final = leaf_idx + 1 == needed_leaves;

            if offset <= leaf_start && end >= leaf_end {
                // Full leaf directly from `data` — zero allocation!
                let src_off = (leaf_start - offset) as usize;
                self.append_leaf(root_id, &data[src_off..src_off + leaf_cap as usize])?;
            } else {
                let leaf_len = if is_final {
                    (end - leaf_start) as usize
                } else {
                    leaf_cap as usize
                };
                let mut payload = vec![0u8; leaf_len];
                if offset < leaf_end && end > leaf_start {
                    let write_from = offset.max(leaf_start);
                    let write_to = end.min(leaf_end);
                    let dst_off = (write_from - leaf_start) as usize;
                    let src_off = (write_from - offset) as usize;
                    let len = (write_to - write_from) as usize;
                    payload[dst_off..dst_off + len].copy_from_slice(&data[src_off..src_off + len]);
                }
                self.append_leaf(root_id, &payload)?;
            }
            cur_leaves += 1;
        }

        Ok(data.len())
    }

    pub fn resize(&self, root_id: &BlockId, new_size: u64) -> VaultResult<()> {
        let current = self.blob_size(root_id)?;
        if new_size == current {
            return Ok(());
        }
        if new_size == 0 {
            self.remove_children_only(root_id)?;
            self.write_leaf(root_id, &[])?;
            return Ok(());
        }
        if new_size > current {
            // Write a single zero byte at new_size - 1 to grow incrementally without huge Vec allocation
            self.write_at(root_id, new_size - 1, &[0u8])?;
            return Ok(());
        }
        // Shrink path
        let leaf_cap = self.max_bytes_per_leaf() as u64;
        let target_leaves = ((new_size - 1) / leaf_cap) + 1;
        let last_leaf_len = (new_size - (target_leaves - 1) * leaf_cap) as usize;
        if target_leaves == 1 {
            let first_leaf_id = self.resolve_leaf(root_id, 0)?;
            let raw = self.load_node_raw(&first_leaf_id)?;
            let (_d, sz) = parse_node_header(&raw)?;
            let keep = last_leaf_len.min(sz as usize);
            let data = raw[NODE_HEADER_LEN..NODE_HEADER_LEN + keep].to_vec();
            self.remove_children_only(root_id)?;
            self.write_leaf(root_id, &data)?;
            return Ok(());
        }
        // For multi-leaf shrink, collect surviving leaf IDs and rebuild inner levels
        let mut surviving = Vec::with_capacity(target_leaves as usize);
        for idx in 0..target_leaves {
            surviving.push(self.resolve_leaf(root_id, idx)?);
        }
        // Trim last surviving leaf
        let last_id = *surviving.last().unwrap();
        let raw = self.load_node_raw(&last_id)?;
        let (_d, sz) = parse_node_header(&raw)?;
        let keep = last_leaf_len.min(sz as usize);
        self.write_leaf(&last_id, &raw[NODE_HEADER_LEN..NODE_HEADER_LEN + keep])?;

        // Remove leaves beyond target_leaves
        let cur_leaves = self.leaf_count(root_id)?;
        for idx in target_leaves..cur_leaves {
            if let Ok(extra_id) = self.resolve_leaf(root_id, idx) {
                let _ = self.blocks.remove(&extra_id);
            }
        }
        // Rebuild inner nodes pointing to surviving leaves
        let max_children = self.max_children_per_inner();
        let mut level_ids = surviving;
        let mut depth: u8 = 1;
        while level_ids.len() > max_children {
            let mut next_level = Vec::new();
            for group in level_ids.chunks(max_children) {
                let id = BlockId::random();
                self.write_inner(&id, depth, group)?;
                next_level.push(id);
            }
            level_ids = next_level;
            depth += 1;
        }
        self.write_inner(root_id, depth, &level_ids)?;
        Ok(())
    }

    pub fn remove_blob(&self, root_id: &BlockId) -> VaultResult<()> {
        self.remove_children_only(root_id)?;
        self.blocks.remove(root_id)
    }

    /// Appends one new leaf block to the right edge of the tree, increasing depth if root is full.
    fn append_leaf(&self, root_id: &BlockId, leaf_data: &[u8]) -> VaultResult<BlockId> {
        let new_leaf_id = BlockId::random();
        self.write_leaf(&new_leaf_id, leaf_data)?;

        let raw = self.load_node_raw(root_id)?;
        let (depth, size) = parse_node_header(&raw)?;
        if depth == 0 {
            // Move existing single leaf down to a child block; root becomes depth=1
            let old_leaf_id = BlockId::random();
            self.write_leaf(
                &old_leaf_id,
                &raw[NODE_HEADER_LEN..NODE_HEADER_LEN + size as usize],
            )?;
            self.write_inner(root_id, 1, &[old_leaf_id, new_leaf_id])?;
            return Ok(new_leaf_id);
        }

        if self.try_append_leaf_into_inner(root_id, new_leaf_id)? {
            return Ok(new_leaf_id);
        }

        // Root inner node is full: push root down to a child and increase depth by 1
        let old_root_copy = BlockId::random();
        self.blocks.store(&old_root_copy, &raw)?;
        let new_branch = self.create_single_leaf_branch(depth, new_leaf_id)?;
        self.write_inner(root_id, depth + 1, &[old_root_copy, new_branch])?;
        Ok(new_leaf_id)
    }

    fn try_append_leaf_into_inner(
        &self,
        node_id: &BlockId,
        new_leaf_id: BlockId,
    ) -> VaultResult<bool> {
        let raw = self.load_node_raw(node_id)?;
        let (depth, size) = parse_node_header(&raw)?;
        let mut children = parse_inner_children(&raw, size as usize)?;
        let max_children = self.max_children_per_inner();

        if depth == 1 {
            if children.len() < max_children {
                children.push(new_leaf_id);
                self.write_inner(node_id, 1, &children)?;
                return Ok(true);
            }
            return Ok(false);
        }

        if let Some(&last_child) = children.last()
            && self.try_append_leaf_into_inner(&last_child, new_leaf_id)?
        {
            return Ok(true);
        }

        if children.len() < max_children {
            let new_branch = self.create_single_leaf_branch(depth - 1, new_leaf_id)?;
            children.push(new_branch);
            self.write_inner(node_id, depth, &children)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn create_single_leaf_branch(&self, depth: u8, leaf_id: BlockId) -> VaultResult<BlockId> {
        let mut cur = leaf_id;
        for d in 1..=depth {
            let parent = BlockId::random();
            self.write_inner(&parent, d, &[cur])?;
            cur = parent;
        }
        Ok(cur)
    }

    fn remove_children_only(&self, node_id: &BlockId) -> VaultResult<()> {
        let Some(raw) = self.blocks.load(node_id)? else {
            return Ok(());
        };
        let (depth, size) = parse_node_header(&raw)?;
        if depth == 0 {
            return Ok(());
        }
        let children = parse_inner_children(&raw, size as usize)?;
        for child in children {
            self.remove_blob(&child)?;
        }
        Ok(())
    }

    fn resolve_leaf(&self, node_id: &BlockId, mut leaf_idx: u64) -> VaultResult<BlockId> {
        let mut current = *node_id;
        loop {
            let raw = self.load_node_raw(&current)?;
            let (depth, size) = parse_node_header(&raw)?;
            if depth == 0 {
                return Ok(current);
            }
            let children = parse_inner_children(&raw, size as usize)?;
            let leaves_per_child =
                (self.max_children_per_inner() as u64).pow((depth - 1) as u32);
            let child_idx = (leaf_idx / leaves_per_child) as usize;
            if child_idx >= children.len() {
                return Err(VaultError::Corrupted("leaf index out of range".into()));
            }
            leaf_idx %= leaves_per_child;
            current = children[child_idx];
        }
    }

    fn load_node_raw(&self, id: &BlockId) -> VaultResult<Vec<u8>> {
        self.blocks
            .load(id)?
            .ok_or_else(|| VaultError::NotFound(format!("missing block {id}")))
    }

    fn write_leaf(&self, id: &BlockId, data: &[u8]) -> VaultResult<()> {
        let mut buf = Vec::with_capacity(NODE_HEADER_LEN + data.len());
        buf.extend_from_slice(&NODE_FORMAT_VERSION.to_le_bytes());
        buf.push(0u8);
        buf.push(0u8);
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(data);
        self.blocks.store(id, &buf)
    }

    fn write_inner(&self, id: &BlockId, depth: u8, children: &[BlockId]) -> VaultResult<()> {
        let mut buf = Vec::with_capacity(NODE_HEADER_LEN + children.len() * BLOCK_ID_LEN);
        buf.extend_from_slice(&NODE_FORMAT_VERSION.to_le_bytes());
        buf.push(0u8);
        buf.push(depth);
        buf.extend_from_slice(&(children.len() as u32).to_le_bytes());
        for child in children {
            buf.extend_from_slice(child.as_bytes());
        }
        self.blocks.store(id, &buf)
    }
}

fn parse_node_header(raw: &[u8]) -> VaultResult<(u8, u32)> {
    if raw.len() < NODE_HEADER_LEN {
        return Err(VaultError::Corrupted(
            "data node shorter than 8-byte header".into(),
        ));
    }
    let ver = u16::from_le_bytes(raw[0..2].try_into().unwrap());
    if ver != NODE_FORMAT_VERSION {
        return Err(VaultError::Unsupported(format!("data node version {ver}")));
    }
    let depth = raw[3];
    let size = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    Ok((depth, size))
}

fn parse_inner_children(raw: &[u8], count: usize) -> VaultResult<Vec<BlockId>> {
    let needed = NODE_HEADER_LEN + count * BLOCK_ID_LEN;
    if raw.len() < needed {
        return Err(VaultError::Corrupted("inner node truncated".into()));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let start = NODE_HEADER_LEN + i * BLOCK_ID_LEN;
        out.push(BlockId::from_slice(&raw[start..start + BLOCK_ID_LEN])?);
    }
    Ok(out)
}
