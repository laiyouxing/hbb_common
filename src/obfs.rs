//! 传输层混淆（私有协议外壳）。
//!
//! 目的：抹掉 RustDesk 原生帧格式与明文握手在链路上的特征，让客户端与
//! hbbs/hbbr 之间的流量看起来是随机字节流，而不是可被固定特征匹配的
//! protobuf 帧。
//!
//! 结构（每个方向独立）：
//! 1. 连接建立后先发一条固定 56 字节的握手记录：`salt(16) || secretbox(24+16)`，
//!    明文为 `magic(8) || random(16)`。固定长度、内容全随机，不含任何明文标记。
//! 2. 之后每条记录：`masked_len(3) || secretbox(framed(3+payload+padding))`，
//!    其中 `masked_len` 用派生密钥当前计数器的哈希做掩码，padding 为 0..=63
//!    字节随机数据。
//!
//! 密钥：`key(方向) = SHA-256(标签 || len(psk) || psk || salt || "frame")`，
//! 因此每个连接、每个方向都是不同密钥。非对称加密仍由上层
//! `crate::tcp::Encrypt`（NaCl secretbox）负责，本层只负责"不像 RustDesk"。
//!
//! 开关：环境变量 `RUSTDESK_OBFS_KEY` / `OBFS_KEY`，或配置项 `obfs-key`；
//! 两端必须相同。未配置时使用内置默认 key（混淆默认开启）；把它们设成
//! `off`/`none`/`0`/`false` 可显式关闭。

use bytes::{Buf, BufMut, BytesMut};
use sodiumoxide::crypto::secretbox;
use sha2::{Digest, Sha256};
use std::{fmt, io};

/// 握手记录固定长度：salt(16) + secretbox(明文 24 + MAC 16)。
pub const HANDSHAKE_LEN: usize = 56;
/// 单条记录明文里 payload 前面的长度字段宽度。
const LEN_FIELD: usize = 3;
/// 单条记录最大随机填充。
const MAX_PADDING: usize = 63;
/// 握手明文里的魔数，仅用于本端校验，不会出现在链路上。
const MAGIC: &[u8; 8] = b"RD-OBF1\x00";

#[derive(Debug, Clone, Copy)]
pub enum FrameState {
    Head,
    Data(usize),
}

#[derive(Debug, Clone, Copy)]
enum DecState {
    Handshake,
    Head,
    Data(usize),
}

pub struct Obfs {
    /// 对端地址（仅客户端用来记忆「这台服务器不支持混淆」），不参与密钥派生。
    peer: Option<String>,
    /// 是否收到过任何字节（用于区分「对端从不回应」与「握手校验失败」）。
    got_input: bool,
    psk: Vec<u8>,
    salt: [u8; 16],
    key_out: secretbox::Key,
    key_in: Option<secretbox::Key>,
    handshake_sent: bool,
    ctr_out: u64,
    ctr_in: u64,
    dec: DecState,
    /// 已解开、但还没攒够一帧的明文。
    plain: BytesMut,
}

impl fmt::Debug for Obfs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不打印任何密钥材料。
        f.debug_struct("Obfs")
            .field("handshake_sent", &self.handshake_sent)
            .field("ctr_out", &self.ctr_out)
            .field("ctr_in", &self.ctr_in)
            .finish()
    }
}

impl Clone for Obfs {
    fn clone(&self) -> Self {
        Self {
            peer: self.peer.clone(),
            got_input: self.got_input,
            psk: self.psk.clone(),
            salt: self.salt,
            key_out: self.key_out.clone(),
            key_in: self.key_in.clone(),
            handshake_sent: self.handshake_sent,
            ctr_out: self.ctr_out,
            ctr_in: self.ctr_in,
            dec: self.dec,
            plain: self.plain.clone(),
        }
    }
}

/// 内置默认预共享密钥：未显式配置时自动启用混淆。
///
/// 这层只负责「不像 RustDesk」，不是秘密——二进制里可被提取，真正的认证/加密
/// 仍由上层 `crate::tcp::Encrypt`（服务器公钥）负责。需要私有时再显式配 key。
const DEFAULT_PSK: &str = "rustdesk-obfs-default-v1-9c3f1a";

/// 显式关闭混淆的取值（不区分大小写）：`RUSTDESK_OBFS_KEY=off` 等。
fn is_disabled(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "off" | "none" | "disable" | "disabled" | "0" | "false" | "no"
    )
}

// ---- 旧服务器自动回退（客户端用） ----

/// 已确认「只讲明文」的对端地址 → 判定时间。
/// 只用于客户端；服务端进程不会调用 `configured_for`，不影响 hbbs/hbbr。
/// 记了有效期：万一是误判（新服务器在握手前就断开），到期后会自动再试一次混淆。
static LEGACY_PEERS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::OnceLock::new();

/// 回退判定的有效期。
const LEGACY_PEER_TTL: std::time::Duration = std::time::Duration::from_secs(600);

fn legacy_peers() -> &'static std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>> {
    LEGACY_PEERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 该对端是否已被判定为不支持混淆（且判定尚未过期）。
pub fn is_legacy_peer(peer: &str) -> bool {
    let mut guard = match legacy_peers().lock() {
        Ok(g) => g,
        Err(_) => return false,
    };
    match guard.get(peer) {
        Some(at) => {
            if at.elapsed() <= LEGACY_PEER_TTL {
                return true;
            }
            guard.remove(peer);
        }
        None => return false,
    }
    drop(guard);
    log::info!("{}: legacy-peer mark expired, retrying obfs", peer);
    false
}

/// 记录「该对端在收到混淆握手后一个字节都没回就断开」，后续连接改走明文。
pub fn mark_legacy_peer(peer: &str) {
    let mut first = false;
    if let Ok(mut s) = legacy_peers().lock() {
        first = s.insert(peer.to_owned(), std::time::Instant::now()).is_none();
    }
    if first {
        log::warn!(
            "{}: peer closed without answering the obfs handshake, falling back to plaintext",
            peer
        );
    }
}

/// 仅测试用：清空回退记忆。
pub fn clear_legacy_peers() {
    if let Ok(mut s) = legacy_peers().lock() {
        s.clear();
    }
}

/// 混淆总开关：环境变量显式给了 key 时以其为准，否则看配置项 `enable-obfs`。
///
/// 默认开启（配置项为空视为开），只有显式写成 `N`/`off` 才关。
pub fn enabled() -> bool {
    for name in ["RUSTDESK_OBFS_KEY", "OBFS_KEY"] {
        if let Ok(v) = std::env::var(name) {
            let v = v.trim();
            if !v.is_empty() {
                return !is_disabled(v);
            }
        }
    }
    crate::config::Config::get_option("enable-obfs") != "N"
}

/// 读取预共享密钥。
///
/// 优先级：`RUSTDESK_OBFS_KEY` > `OBFS_KEY` > 配置项 `obfs-key` > 内置默认。
/// 前三者任一命中即以其为准（`off`/`none`/`0`/`false`/`no` 表示显式关闭），
/// 全部未配置时返回内置默认 key，即混淆默认开启。
pub fn configured_key() -> Option<Vec<u8>> {
    for name in ["RUSTDESK_OBFS_KEY", "OBFS_KEY"] {
        if let Ok(v) = std::env::var(name) {
            let v = v.trim();
            if !v.is_empty() {
                return if is_disabled(v) {
                    None
                } else {
                    Some(normalize_key(v))
                };
            }
        }
    }
    let v = crate::config::Config::get_option("obfs-key");
    let v = v.trim();
    if !v.is_empty() {
        return if is_disabled(v) {
            None
        } else {
            Some(normalize_key(v))
        };
    }
    Some(normalize_key(DEFAULT_PSK))
}

/// 64 位十六进制直接当 32 字节密钥，其余字符串取 SHA-256。
fn normalize_key(v: &str) -> Vec<u8> {
    if v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = v.as_bytes();
        let mut out = Vec::with_capacity(32);
        let mut i = 0;
        while i < 64 {
            let hi = (bytes[i] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (bytes[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    } else {
        Sha256::digest(v.as_bytes()).to_vec()
    }
}

impl Obfs {
    /// 按配置创建；未配置返回 None。
    pub fn configured() -> Option<Self> {
        if !enabled() {
            return None;
        }
        configured_key().map(Self::new)
    }

    /// 客户端用：已判定该对端不支持混淆时直接返回 None（走明文）。
    pub fn configured_for(peer: &str) -> Option<Self> {
        if !enabled() || is_legacy_peer(peer) {
            return None;
        }
        configured_key().map(|k| Self::new_with_peer(k, Some(peer.to_owned())))
    }

    /// 解包状态还没跨过握手，说明一条完整记录都没收到过。
    pub fn in_handshake(&self) -> bool {
        matches!(self.dec, DecState::Handshake) && self.plain.is_empty()
    }

    pub fn peer(&self) -> Option<&str> {
        self.peer.as_deref()
    }

    pub fn received_any(&self) -> bool {
        self.got_input
    }

    pub fn new(psk: Vec<u8>) -> Self {
        Self::new_with_peer(psk, None)
    }

    /// 带对端标识；仅用于客户端记录「该对端只能明文」的回退。
    pub fn new_with_peer(psk: Vec<u8>, peer: Option<String>) -> Self {
        let mut salt = [0u8; 16];
        sodiumoxide::randombytes::randombytes_into(&mut salt);
        // 让 salt 首字节的低 2 位为 0、且不为 0：老版本服务器把我们的 56 字节握手
        // 当成原生帧头来解析时，`head_len = (b0 & 0x3) + 1` 必为 1 字节头，
        // 帧长 = b0 >> 2，落在 1..=63 之间——它只会再凑几十字节就把这堆随机字节
        // 当 protobuf 解，随即报错断开，于是客户端能很快看到 EOF 并回退明文；
        // 否则随机首字节会让它去等一个最大 1GB 的帧，连接一直挂着直到超时。
        // salt 只参与密钥派生、无需保密，牺牲 2 bit 熵是刻意的。
        salt[0] &= 0xFC;
        if salt[0] == 0 {
            salt[0] = 4;
        }
        let key_out = derive_key(&psk, &salt);
        Self {
            peer,
            got_input: false,
            psk,
            salt,
            key_out,
            key_in: None,
            handshake_sent: false,
            ctr_out: 0,
            ctr_in: 0,
            dec: DecState::Handshake,
            plain: BytesMut::new(),
        }
    }

    /// 把一帧明文包装成一条或多条记录写入 `out`。
    pub fn encode_into(&mut self, framed: &[u8], out: &mut BytesMut) -> io::Result<()> {
        if !self.handshake_sent {
            self.write_handshake(out);
            self.handshake_sent = true;
        }
        if framed.len() > 0xFFFFFF - LEN_FIELD - MAX_PADDING - 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "obfs frame too large",
            ));
        }
        let pad = random_padding();
        let mut pt = Vec::with_capacity(LEN_FIELD + framed.len() + pad.len());
        pt.extend_from_slice(&(framed.len() as u32).to_be_bytes()[1..]);
        pt.extend_from_slice(framed);
        pt.extend_from_slice(&pad);
        let ct = secretbox::seal(&pt, &make_nonce(self.ctr_out), &self.key_out);
        let mask = header_mask(key_bytes(&self.key_out), self.ctr_out);
        let len = ct.len();
        if len > 0xFFFFFF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "obfs record too large",
            ));
        }
        out.put_u8(((len >> 16) as u8) ^ mask[0]);
        out.put_u8(((len >> 8) as u8) ^ mask[1]);
        out.put_u8((len as u8) ^ mask[2]);
        out.extend_from_slice(&ct);
        self.ctr_out = self.ctr_out.wrapping_add(1);
        Ok(())
    }

    fn write_handshake(&self, out: &mut BytesMut) {
        let mut body = [0u8; 24];
        body[..8].copy_from_slice(MAGIC);
        sodiumoxide::randombytes::randombytes_into(&mut body[8..]);
        let ct = secretbox::seal(&body, &handshake_nonce(), &self.key_out);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&ct);
    }

    /// 解出一条完整帧；数据不够返回 None。
    pub fn decode(
        &mut self,
        src: &mut BytesMut,
        state: &mut FrameState,
        max_packet_length: usize,
        raw: bool,
    ) -> io::Result<Option<BytesMut>> {
        if !src.is_empty() {
            self.got_input = true;
        }
        loop {
            if raw {
                if !self.plain.is_empty() {
                    let n = self.plain.len();
                    return Ok(Some(self.plain.split_to(n)));
                }
            } else if let Some(frame) = extract_frame(&mut self.plain, state, max_packet_length)? {
                return Ok(Some(frame));
            }
            if !self.feed(src)? {
                return Ok(None);
            }
        }
    }

    /// 从链路缓冲区里消费一条记录的解密结果，返回是否有进展。
    fn feed(&mut self, src: &mut BytesMut) -> io::Result<bool> {
        loop {
            match self.dec {
                DecState::Handshake => {
                    if src.len() < HANDSHAKE_LEN {
                        return Ok(false);
                    }
                    let hs = src.split_to(HANDSHAKE_LEN);
                    let mut salt = [0u8; 16];
                    salt.copy_from_slice(&hs[..16]);
                    let key = derive_key(&self.psk, &salt);
                    let body = secretbox::open(&hs[16..], &handshake_nonce(), &key)
                        .map_err(|_| bad_frame("obfs handshake rejected"))?;
                    if body.len() < 8 || &body[..8] != MAGIC {
                        return Err(bad_frame("obfs handshake magic mismatch"));
                    }
                    self.key_in = Some(key);
                    self.dec = DecState::Head;
                }
                DecState::Head => {
                    if src.len() < 3 {
                        return Ok(false);
                    }
                    let key = match self.key_in.as_ref() {
                        Some(k) => k,
                        None => return Err(bad_frame("obfs key missing")),
                    };
                    let mask = header_mask(key_bytes(key), self.ctr_in);
                    let len = (((src[0] ^ mask[0]) as usize) << 16)
                        | (((src[1] ^ mask[1]) as usize) << 8)
                        | ((src[2] ^ mask[2]) as usize);
                    src.advance(3);
                    if len < LEN_FIELD + 16 {
                        return Err(bad_frame("obfs record length invalid"));
                    }
                    self.dec = DecState::Data(len);
                }
                DecState::Data(len) => {
                    if src.len() < len {
                        return Ok(false);
                    }
                    let ct = src.split_to(len);
                    let key = match self.key_in.as_ref() {
                        Some(k) => k,
                        None => return Err(bad_frame("obfs key missing")),
                    };
                    let pt = secretbox::open(&ct, &make_nonce(self.ctr_in), key)
                        .map_err(|_| bad_frame("obfs record rejected"))?;
                    if pt.len() < LEN_FIELD {
                        return Err(bad_frame("obfs payload length invalid"));
                    }
                    let real = ((pt[0] as usize) << 16) | ((pt[1] as usize) << 8) | pt[2] as usize;
                    if real > pt.len() - LEN_FIELD {
                        return Err(bad_frame("obfs payload overflow"));
                    }
                    self.plain
                        .extend_from_slice(&pt[LEN_FIELD..LEN_FIELD + real]);
                    self.ctr_in = self.ctr_in.wrapping_add(1);
                    self.dec = DecState::Head;
                    return Ok(true);
                }
            }
        }
    }
}

fn bad_frame(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn key_bytes(key: &secretbox::Key) -> &[u8; 32] {
    &key.0
}

/// 方向密钥：AA 两侧用同一标签，靠各自随机 salt 区分方向与连接。
fn derive_key(psk: &[u8], salt: &[u8; 16]) -> secretbox::Key {
    let mut h = Sha256::new();
    h.update(b"rustdesk-obfs-v1");
    h.update((psk.len() as u32).to_be_bytes());
    h.update(psk);
    h.update(salt);
    h.update(b"frame");
    let d = h.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&d[..32]);
    secretbox::Key(k)
}

/// 握手专用 nonce：全 0xFF，与数据记录（计数器从 0 开始）的 nonce 空间隔离。
fn handshake_nonce() -> secretbox::Nonce {
    secretbox::Nonce([0xFF; 24])
}

fn make_nonce(ctr: u64) -> secretbox::Nonce {
    let mut n = [0u8; 24];
    n[16..].copy_from_slice(&ctr.to_be_bytes());
    secretbox::Nonce(n)
}

/// 记录长度掩码：由方向密钥与该方向计数器决定，两端可自行推算。
fn header_mask(key: &[u8; 32], ctr: u64) -> [u8; 3] {
    let mut h = Sha256::new();
    h.update(b"rustdesk-obfs-hdr");
    h.update(key);
    h.update(ctr.to_be_bytes());
    let d = h.finalize();
    [d[0], d[1], d[2]]
}

fn random_padding() -> Vec<u8> {
    let mut n = [0u8; 1];
    sodiumoxide::randombytes::randombytes_into(&mut n);
    let pad = (n[0] as usize) % (MAX_PADDING + 1);
    let mut v = vec![0u8; pad];
    sodiumoxide::randombytes::randombytes_into(&mut v);
    v
}

/// 从明文缓冲区取出一个完整帧（与原 BytesCodec 的 head/data 规则一致：
/// 长度字段包含在帧内，`n` 为去掉帧头后的 payload 长度）。
fn extract_frame(
    buf: &mut BytesMut,
    state: &mut FrameState,
    max_packet_length: usize,
) -> io::Result<Option<BytesMut>> {
    let n = match *state {
        FrameState::Head => {
            if buf.is_empty() {
                return Ok(None);
            }
            let head_len = ((buf[0] & 0x3) + 1) as usize;
            if buf.len() < head_len {
                return Ok(None);
            }
            let mut n = buf[0] as usize;
            if head_len > 1 {
                n |= (buf[1] as usize) << 8;
            }
            if head_len > 2 {
                n |= (buf[2] as usize) << 16;
            }
            if head_len > 3 {
                n |= (buf[3] as usize) << 24;
            }
            n >>= 2;
            if n > max_packet_length {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Too big packet"));
            }
            buf.advance(head_len);
            *state = FrameState::Data(n);
            n
        }
        FrameState::Data(n) => n,
    };
    if buf.len() < n {
        return Ok(None);
    }
    let out = buf.split_to(n);
    *state = FrameState::Head;
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 按原生帧规则加长度头（与原 BytesCodec 一致）。
    fn frame(payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(len + 4);
        if len <= 0x3F {
            out.push((len << 2) as u8);
        } else if len <= 0x3FFF {
            out.extend_from_slice(&(((len << 2) as u16) | 0x1).to_le_bytes());
        } else if len <= 0x3FFFFF {
            let h = (len << 2) as u32 | 0x2;
            out.extend_from_slice(&(h as u16).to_le_bytes());
            out.push((h >> 16) as u8);
        } else {
            out.extend_from_slice(&((len << 2) as u32 | 0x3).to_le_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    fn session(psk: &[u8]) -> (Obfs, Obfs) {
        (Obfs::new(psk.to_vec()), Obfs::new(psk.to_vec()))
    }

    fn decode_all(dec: &mut Obfs, buf: &mut BytesMut, state: &mut FrameState) -> BytesMut {
        let mut out = BytesMut::new();
        while let Some(frame) = dec.decode(buf, state, usize::MAX, false).unwrap() {
            out.extend_from_slice(&frame);
        }
        out
    }

    #[test]
    fn roundtrip_small_and_large() {
        for len in [0usize, 1, 63, 64, 1000, 0x4000, 0x400000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let framed = frame(&payload);
            let (mut enc, mut dec) = session(b"unit-test-key");
            let mut wire = BytesMut::new();
            enc.encode_into(&framed, &mut wire).unwrap();
            let mut buf = BytesMut::from(&wire[..wire.len() / 2]);
            let mut state = FrameState::Head;
            assert!(dec
                .decode(&mut buf, &mut state, usize::MAX, false)
                .unwrap()
                .is_none());
            buf.extend_from_slice(&wire[wire.len() / 2..]);
            let got = decode_all(&mut dec, &mut buf, &mut state);
            assert_eq!(&got[..], &payload[..], "len {}", len);
        }
    }

    #[test]
    fn multiple_frames_in_one_buffer() {
        let (mut enc, mut dec) = session(b"k");
        let mut wire = BytesMut::new();
        enc.encode_into(&frame(b"first"), &mut wire).unwrap();
        enc.encode_into(&frame(b"second"), &mut wire).unwrap();
        let mut state = FrameState::Head;
        let mut buf = wire.clone();
        assert_eq!(&dec.decode(&mut buf, &mut state, usize::MAX, false).unwrap().unwrap()[..], b"first");
        assert_eq!(&dec.decode(&mut buf, &mut state, usize::MAX, false).unwrap().unwrap()[..], b"second");
        assert!(dec.decode(&mut buf, &mut state, usize::MAX, false).unwrap().is_none());
    }

    #[test]
    fn wire_has_no_plaintext_marker() {
        let (mut enc, _) = session(b"k");
        let mut wire = BytesMut::new();
        enc.encode_into(&frame(b"RegisterPeer"), &mut wire).unwrap();
        let hay = &wire[..];
        assert!(!hay.windows(12).any(|w| w == b"RegisterPeer"));
    }

    #[test]
    fn wrong_key_is_rejected() {
        let (mut enc, _) = session(b"key-a");
        let mut wire = BytesMut::new();
        enc.encode_into(&frame(b"secret payload"), &mut wire).unwrap();
        let (_, mut dec) = session(b"key-b");
        let mut state = FrameState::Head;
        assert!(dec.decode(&mut wire, &mut state, usize::MAX, false).is_err());
    }

    /// 环境变量是进程级全局状态，涉及它的用例串行执行。
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn default_key_enables_obfs_when_unset() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("RUSTDESK_OBFS_KEY");
        std::env::remove_var("OBFS_KEY");
        let k = configured_key().expect("未配置时应回退到内置默认 key，即默认开启");
        assert_eq!(k, normalize_key(DEFAULT_PSK));
        assert_eq!(k.len(), 32);
        assert!(Obfs::configured().is_some());
    }

    #[test]
    fn explicit_off_disables_obfs() {
        let _g = ENV_LOCK.lock().unwrap();
        for v in ["off", "NONE", "0", "false", "no"] {
            std::env::set_var("RUSTDESK_OBFS_KEY", v);
            assert!(configured_key().is_none(), "{v} 应关闭混淆");
        }
        std::env::remove_var("RUSTDESK_OBFS_KEY");
        assert!(configured_key().is_some());
    }

    #[test]
    fn explicit_key_overrides_default() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("RUSTDESK_OBFS_KEY", "my-private-psk");
        assert_eq!(configured_key().unwrap(), normalize_key("my-private-psk"));
        std::env::remove_var("RUSTDESK_OBFS_KEY");
    }

    #[test]
    fn legacy_peer_falls_back_to_plaintext() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::remove_var("RUSTDESK_OBFS_KEY");
        std::env::remove_var("OBFS_KEY");
        let peer = "203.0.113.9:21116";
        assert!(Obfs::configured_for(peer).is_some(), "未标记时走混淆");
        mark_legacy_peer(peer);
        assert!(is_legacy_peer(peer));
        assert!(Obfs::configured_for(peer).is_none(), "标记后走明文");
        assert!(
            Obfs::configured_for("203.0.113.10:21116").is_some(),
            "只影响被标记的那一个对端"
        );
    }
}
