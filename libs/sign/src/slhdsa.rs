//! SLH-DSA-SHAKE-192s (FIPS 205), the stateless hash-based signature that
//! guards the root of trust: its security rests on SHAKE256 alone.

use crate::keccak::{SHAKE256, Shake};

const N: usize = 24;
const FULL_HEIGHT: usize = 63;
const LAYERS: usize = 7;
const TREE_HEIGHT: usize = 9;
const FORS_HEIGHT: usize = 14;
const FORS_TREES: usize = 17;
const LOG_W: usize = 4;
const W: usize = 1 << LOG_W;
const MESSAGE_CHAINS: usize = 2 * N;
const CHECKSUM_CHAINS: usize = 3;
const CHAINS: usize = MESSAGE_CHAINS + CHECKSUM_CHAINS;
const FORS_DIGEST: usize = (FORS_TREES * FORS_HEIGHT).div_ceil(8);
const TREE_INDEX_BYTES: usize = (FULL_HEIGHT - TREE_HEIGHT).div_ceil(8);
const LEAF_INDEX_BYTES: usize = TREE_HEIGHT.div_ceil(8);
const DIGEST: usize = FORS_DIGEST + TREE_INDEX_BYTES + LEAF_INDEX_BYTES;
const WOTS_SIGNATURE: usize = CHAINS * N;
const XMSS_SIGNATURE: usize = WOTS_SIGNATURE + TREE_HEIGHT * N;
const FORS_SIGNATURE: usize = FORS_TREES * (1 + FORS_HEIGHT) * N;
pub const SEED: usize = 3 * N;
pub const PUBLIC_KEY: usize = 2 * N;
pub const SIGNATURE: usize = N + FORS_SIGNATURE + LAYERS * XMSS_SIGNATURE;

type Node = [u8; N];

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// The 32-byte hash address of FIPS 205, section 4.2.
#[derive(Clone, Copy, Default)]
struct Address([u8; 32]);

impl Address {
    fn set_word(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn word(&self, at: usize) -> u32 {
        u32::from_be_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }

    fn set_layer(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    fn set_type(&mut self, kind: u32) {
        self.set_word(16, kind);
        self.0[20..].fill(0);
    }

    fn with_type(self, kind: u32) -> Self {
        let mut address = self;
        address.set_type(kind);
        address.set_key_pair(self.key_pair());
        address
    }

    fn set_key_pair(&mut self, key_pair: u32) {
        self.set_word(20, key_pair);
    }

    fn key_pair(&self) -> u32 {
        self.word(20)
    }

    fn set_chain(&mut self, chain: u32) {
        self.set_word(24, chain);
    }

    fn set_height(&mut self, height: u32) {
        self.set_word(24, height);
    }

    fn set_hash(&mut self, hash: u32) {
        self.set_word(28, hash);
    }

    fn set_index(&mut self, index: u32) {
        self.set_word(28, index);
    }

    fn index(&self) -> u32 {
        self.word(28)
    }
}

/// The public seed and, when signing, the secret seed of one key.
struct Keys<'a> {
    public_seed: &'a [u8],
    secret_seed: &'a [u8],
}

impl Keys<'_> {
    fn hash(&self, address: &Address, parts: &[&[u8]]) -> Node {
        let mut shake = Shake::new(SHAKE256);
        shake.absorb(self.public_seed);
        shake.absorb(&address.0);
        for part in parts {
            shake.absorb(part);
        }
        let mut out = [0; N];
        shake.squeeze(&mut out);
        out
    }

    fn secret(&self, address: &Address) -> Node {
        self.hash(address, &[self.secret_seed])
    }

    fn pair(&self, address: &Address, left: &Node, right: &Node) -> Node {
        self.hash(address, &[left, right])
    }

    fn chain(&self, mut node: Node, start: usize, steps: usize, address: &mut Address) -> Node {
        for step in start..start + steps {
            address.set_hash(step as u32);
            node = self.hash(address, &[&node]);
        }
        node
    }

    fn wots_secret(&self, address: &Address, chain: usize) -> Node {
        let mut secret = address.with_type(WOTS_PRF);
        secret.set_chain(chain as u32);
        self.secret(&secret)
    }

    fn wots_public(&self, address: &mut Address) -> Node {
        let mut ends = [0; WOTS_SIGNATURE];
        for (chain, end) in ends.chunks_exact_mut(N).enumerate() {
            address.set_chain(chain as u32);
            end.copy_from_slice(&self.chain(self.wots_secret(address, chain), 0, W - 1, address));
        }
        self.hash(&address.with_type(WOTS_PK), &[&ends])
    }

    fn wots_sign(&self, message: &Node, address: &mut Address, out: &mut [u8]) {
        for (chain, (steps, part)) in chain_lengths(message)
            .into_iter()
            .zip(out.chunks_exact_mut(N))
            .enumerate()
        {
            address.set_chain(chain as u32);
            part.copy_from_slice(&self.chain(self.wots_secret(address, chain), 0, steps, address));
        }
    }

    fn wots_public_from(&self, signature: &[u8], message: &Node, address: &mut Address) -> Node {
        let mut ends = [0; WOTS_SIGNATURE];
        let parts = signature.chunks_exact(N).zip(ends.chunks_exact_mut(N));
        for (chain, (steps, (part, end))) in
            chain_lengths(message).into_iter().zip(parts).enumerate()
        {
            address.set_chain(chain as u32);
            end.copy_from_slice(&self.chain(to_node(part), steps, W - 1 - steps, address));
        }
        self.hash(&address.with_type(WOTS_PK), &[&ends])
    }

    fn xmss_node(&self, index: u32, height: usize, address: &mut Address) -> Node {
        if height == 0 {
            address.set_type(WOTS_HASH);
            address.set_key_pair(index);
            return self.wots_public(address);
        }
        let left = self.xmss_node(2 * index, height - 1, address);
        let right = self.xmss_node(2 * index + 1, height - 1, address);
        address.set_type(TREE);
        address.set_height(height as u32);
        address.set_index(index);
        self.pair(address, &left, &right)
    }

    fn xmss_sign(&self, message: &Node, leaf: u32, address: &mut Address, out: &mut [u8]) {
        let (wots, path) = out.split_at_mut(WOTS_SIGNATURE);
        for (height, node) in path.chunks_exact_mut(N).enumerate() {
            node.copy_from_slice(&self.xmss_node((leaf >> height) ^ 1, height, address));
        }
        address.set_type(WOTS_HASH);
        address.set_key_pair(leaf);
        self.wots_sign(message, address, wots);
    }

    fn xmss_root_from(
        &self,
        signature: &[u8],
        message: &Node,
        leaf: u32,
        address: &mut Address,
    ) -> Node {
        let (wots, path) = signature.split_at(WOTS_SIGNATURE);
        address.set_type(WOTS_HASH);
        address.set_key_pair(leaf);
        let start = self.wots_public_from(wots, message, address);
        address.set_type(TREE);
        address.set_index(leaf);
        self.climb(start, leaf, path, 0, address)
    }

    /// Hashes `node` up its authentication `path`, from tree height `base`.
    fn climb(
        &self,
        mut node: Node,
        position: u32,
        path: &[u8],
        base: u32,
        address: &mut Address,
    ) -> Node {
        for (level, sibling) in path.chunks_exact(N).enumerate() {
            let sibling = to_node(sibling);
            address.set_height(base + level as u32 + 1);
            address.set_index(address.index() / 2);
            node = if (position >> level) & 1 == 0 {
                self.pair(address, &node, &sibling)
            } else {
                self.pair(address, &sibling, &node)
            };
        }
        node
    }

    fn hypertree_sign(&self, mut message: Node, mut tree: u64, mut leaf: u32, out: &mut [u8]) {
        for (layer, part) in out.chunks_exact_mut(XMSS_SIGNATURE).enumerate() {
            let mut address = Address::default();
            address.set_layer(layer as u32);
            address.set_tree(tree);
            self.xmss_sign(&message, leaf, &mut address, part);
            message = self.xmss_root_from(part, &message, leaf, &mut address);
            leaf = (tree % (1 << TREE_HEIGHT)) as u32;
            tree >>= TREE_HEIGHT;
        }
    }

    fn hypertree_root(
        &self,
        mut message: Node,
        mut tree: u64,
        mut leaf: u32,
        signature: &[u8],
    ) -> Node {
        for (layer, part) in signature.chunks_exact(XMSS_SIGNATURE).enumerate() {
            let mut address = Address::default();
            address.set_layer(layer as u32);
            address.set_tree(tree);
            message = self.xmss_root_from(part, &message, leaf, &mut address);
            leaf = (tree % (1 << TREE_HEIGHT)) as u32;
            tree >>= TREE_HEIGHT;
        }
        message
    }

    fn fors_secret(&self, address: &Address, index: u32) -> Node {
        let mut secret = address.with_type(FORS_PRF);
        secret.set_index(index);
        self.secret(&secret)
    }

    fn fors_node(&self, index: u32, height: usize, address: &mut Address) -> Node {
        if height == 0 {
            let secret = self.fors_secret(address, index);
            address.set_height(0);
            address.set_index(index);
            return self.hash(address, &[&secret]);
        }
        let left = self.fors_node(2 * index, height - 1, address);
        let right = self.fors_node(2 * index + 1, height - 1, address);
        address.set_height(height as u32);
        address.set_index(index);
        self.pair(address, &left, &right)
    }

    fn fors_sign(&self, digest: &[u8], address: &mut Address, out: &mut [u8]) {
        let parts = out.chunks_exact_mut((1 + FORS_HEIGHT) * N);
        for (tree, (leaf, part)) in fors_leaves(digest).zip(parts).enumerate() {
            let first = (tree << FORS_HEIGHT) as u32;
            let (secret, path) = part.split_at_mut(N);
            secret.copy_from_slice(&self.fors_secret(address, first + leaf));
            for (height, node) in path.chunks_exact_mut(N).enumerate() {
                let index = (first >> height) + ((leaf >> height) ^ 1);
                node.copy_from_slice(&self.fors_node(index, height, address));
            }
        }
    }

    fn fors_public_from(&self, signature: &[u8], digest: &[u8], address: &mut Address) -> Node {
        let mut roots = [0; FORS_TREES * N];
        let parts = signature
            .chunks_exact((1 + FORS_HEIGHT) * N)
            .zip(roots.chunks_exact_mut(N));
        for (tree, (leaf, (part, root))) in fors_leaves(digest).zip(parts).enumerate() {
            let (secret, path) = part.split_at(N);
            let position = ((tree << FORS_HEIGHT) as u32) + leaf;
            address.set_height(0);
            address.set_index(position);
            let start = self.hash(address, &[secret]);
            root.copy_from_slice(&self.climb(start, leaf, path, 0, address));
        }
        self.hash(&address.with_type(FORS_ROOTS), &[&roots])
    }
}

fn to_node(bytes: &[u8]) -> Node {
    let mut node = [0; N];
    node.copy_from_slice(bytes);
    node
}

fn nibbles(bytes: &[u8]) -> impl Iterator<Item = usize> + '_ {
    bytes
        .iter()
        .flat_map(|&byte| [usize::from(byte >> 4), usize::from(byte & 15)])
}

/// The steps each Winternitz chain walks for `message`, checksum included.
fn chain_lengths(message: &Node) -> [usize; CHAINS] {
    let checksum: usize = nibbles(message).map(|digit| W - 1 - digit).sum();
    let checksum = ((checksum << 4) as u16).to_be_bytes();
    let mut lengths = [0; CHAINS];
    let digits = nibbles(message).chain(nibbles(&checksum).take(CHECKSUM_CHAINS));
    for (length, digit) in lengths.iter_mut().zip(digits) {
        *length = digit;
    }
    lengths
}

/// The leaf each FORS tree reveals: `digest` read as 14-bit big-endian numbers.
fn fors_leaves(digest: &[u8]) -> impl Iterator<Item = u32> + '_ {
    (0..FORS_TREES).map(move |tree| {
        (0..FORS_HEIGHT).fold(0, |value, bit| {
            let at = tree * FORS_HEIGHT + bit;
            (value << 1) | u32::from((digest[at / 8] >> (7 - at % 8)) & 1)
        })
    })
}

fn shake_groups(groups: &[&[&[u8]]], out: &mut [u8]) {
    let mut shake = Shake::new(SHAKE256);
    for part in groups.iter().copied().flatten() {
        shake.absorb(part);
    }
    shake.squeeze(out);
}

fn big_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

/// Splits the message digest into the FORS digest, the tree and the leaf.
fn locate(random: &[u8], public: &[u8; PUBLIC_KEY], message: &[&[u8]]) -> ([u8; DIGEST], u64, u32) {
    let mut digest = [0; DIGEST];
    shake_groups(&[&[random, public], message], &mut digest);
    let (tree, leaf) = digest[FORS_DIGEST..].split_at(TREE_INDEX_BYTES);
    let tree = big_endian(tree) & ((1 << (FULL_HEIGHT - TREE_HEIGHT)) - 1);
    let leaf = (big_endian(leaf) & ((1 << TREE_HEIGHT) - 1)) as u32;
    (digest, tree, leaf)
}

fn prefix(context: &[u8]) -> [u8; 2] {
    [0, context.len() as u8]
}

#[must_use]
pub fn public_key(seed: &[u8; SEED]) -> [u8; PUBLIC_KEY] {
    let (secret_seed, rest) = seed.split_at(N);
    let public_seed = &rest[N..];
    let keys = Keys {
        public_seed,
        secret_seed,
    };
    let mut address = Address::default();
    address.set_layer(LAYERS as u32 - 1);
    let root = keys.xmss_node(0, TREE_HEIGHT, &mut address);
    let mut public = [0; PUBLIC_KEY];
    public[..N].copy_from_slice(public_seed);
    public[N..].copy_from_slice(&root);
    public
}

/// Signs deterministically, as FIPS 205 allows, with a context of at most
/// 255 bytes.
#[must_use]
pub fn sign(seed: &[u8; SEED], context: &[u8], message: &[u8]) -> [u8; SIGNATURE] {
    let (secret_seed, rest) = seed.split_at(N);
    let (message_seed, public_seed) = rest.split_at(N);
    let public = public_key(seed);
    let message = [&prefix(context)[..], context, message];
    let mut random = [0; N];
    shake_groups(&[&[message_seed, public_seed], &message], &mut random);
    let (digest, tree, leaf) = locate(&random, &public, &message);
    let keys = Keys {
        public_seed,
        secret_seed,
    };
    let mut signature = [0; SIGNATURE];
    let (head, hypertree) = signature.split_at_mut(N + FORS_SIGNATURE);
    head[..N].copy_from_slice(&random);
    let mut address = Address::default();
    address.set_tree(tree);
    address.set_type(FORS_TREE);
    address.set_key_pair(leaf);
    keys.fors_sign(&digest[..FORS_DIGEST], &mut address, &mut head[N..]);
    let fors_public = keys.fors_public_from(&head[N..], &digest[..FORS_DIGEST], &mut address);
    keys.hypertree_sign(fors_public, tree, leaf, hypertree);
    signature
}

#[must_use]
pub fn verify(
    public: &[u8; PUBLIC_KEY],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE],
) -> bool {
    if context.len() > 255 {
        return false;
    }
    let (public_seed, root) = public.split_at(N);
    let (random, rest) = signature.split_at(N);
    let (fors, hypertree) = rest.split_at(FORS_SIGNATURE);
    let (digest, tree, leaf) = locate(random, public, &[&prefix(context), context, message]);
    let keys = Keys {
        public_seed,
        secret_seed: &[],
    };
    let mut address = Address::default();
    address.set_tree(tree);
    address.set_type(FORS_TREE);
    address.set_key_pair(leaf);
    let fors_public = keys.fors_public_from(fors, &digest[..FORS_DIGEST], &mut address);
    keys.hypertree_root(fors_public, tree, leaf, hypertree) == root
}
