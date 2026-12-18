use crate::obfs::{FrameState, Obfs};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

// Bound speculative allocation from untrusted frame headers.
const MAX_PREALLOCATED_PAYLOAD_LEN: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct BytesCodec {
    state: FrameState,
    raw: bool,
    max_packet_length: usize,
    obfs: Option<Obfs>,
}

impl Default for BytesCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl BytesCodec {
    pub fn new() -> Self {
        Self {
            state: FrameState::Head,
            raw: false,
            max_packet_length: usize::MAX,
            obfs: None,
        }
    }

    /// 当配置了 `obfs-key` 时启用传输混淆，否则等价于 `new()`。
    pub fn new_obfs() -> Self {
        let mut codec = Self::new();
        codec.obfs = Obfs::configured();
        codec
    }

    /// 客户端用：对已被判定「不讲混淆」的对端直接走明文。
    pub fn new_obfs_for(peer: &str) -> Self {
        let mut codec = Self::new();
        codec.obfs = Obfs::configured_for(peer);
        codec
    }

    pub fn set_raw(&mut self) {
        self.raw = true;
    }

    pub fn set_max_packet_length(&mut self, n: usize) {
        self.max_packet_length = n;
    }

    fn decode_head(&mut self, src: &mut BytesMut) -> io::Result<Option<usize>> {
        if src.is_empty() {
            return Ok(None);
        }
        let head_len = ((src[0] & 0x3) + 1) as usize;
        if src.len() < head_len {
            return Ok(None);
        }
        let mut n = src[0] as usize;
        if head_len > 1 {
            n |= (src[1] as usize) << 8;
        }
        if head_len > 2 {
            n |= (src[2] as usize) << 16;
        }
        if head_len > 3 {
            n |= (src[3] as usize) << 24;
        }
        n >>= 2;
        if n > self.max_packet_length {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Too big packet"));
        }
        src.advance(head_len);
        // Do not reserve the full header-declared length: a peer can advertise a huge
        // frame and force excessive allocation before sending the payload.
        src.reserve(
            n.saturating_sub(src.len())
                .min(MAX_PREALLOCATED_PAYLOAD_LEN),
        );
        Ok(Some(n))
    }

    fn decode_data(&self, n: usize, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        if src.len() < n {
            return Ok(None);
        }
        Ok(Some(src.split_to(n)))
    }

    /// 按原生帧规则给 payload 加长度头（混淆层内部仍复用同一帧格式）。
    fn frame(&self, data: &[u8]) -> io::Result<BytesMut> {
        let mut out = BytesMut::with_capacity(data.len() + 4);
        if self.raw {
            out.extend_from_slice(data);
            return Ok(out);
        }
        let len = data.len();
        if len <= 0x3F {
            out.put_u8((len << 2) as u8);
        } else if len <= 0x3FFF {
            out.put_u16_le((len << 2) as u16 | 0x1);
        } else if len <= 0x3FFFFF {
            let h = (len << 2) as u32 | 0x2;
            out.put_u16_le((h & 0xFFFF) as u16);
            out.put_u8((h >> 16) as u8);
        } else if len <= 0x3FFFFFFF {
            out.put_u32_le((len << 2) as u32 | 0x3);
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Overflow"));
        }
        out.extend_from_slice(data);
        Ok(out)
    }
}

impl Decoder for BytesCodec {
    type Item = BytesMut;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, io::Error> {
        let max_packet_length = self.max_packet_length;
        let raw = self.raw;
        if let Some(obfs) = self.obfs.as_mut() {
            return obfs.decode(src, &mut self.state, max_packet_length, raw);
        }
        if raw {
            if !src.is_empty() {
                let len = src.len();
                return Ok(Some(src.split_to(len)));
            } else {
                return Ok(None);
            }
        }
        let n = match self.state {
            FrameState::Head => match self.decode_head(src)? {
                Some(n) => {
                    self.state = FrameState::Data(n);
                    n
                }
                None => return Ok(None),
            },
            FrameState::Data(n) => n,
        };

        match self.decode_data(n, src)? {
            Some(data) => {
                self.state = FrameState::Head;
                Ok(Some(data))
            }
            None => Ok(None),
        }
    }

    /// 对端关闭时若连一条混淆握手都没收到，判定为「老服务器 / 未启用混淆」，
    /// 记住该地址，下一次重连由 `new_obfs_for` 直接改走明文（见 `Obfs::mark_legacy_peer`）。
    fn decode_eof(&mut self, src: &mut BytesMut) -> Result<Option<BytesMut>, io::Error> {
        let decoded = self.decode(src);
        // 先解一次，`decode` 会把「本次确实收到过字节」记到 obfs 上；只有
        // 一个字节都没收到、连握手都没搭起来的 EOF 才判定为老服务器。
        if let Some(obfs) = self.obfs.as_ref() {
            if obfs.in_handshake() && !obfs.received_any() {
                if let Some(peer) = obfs.peer() {
                    crate::obfs::mark_legacy_peer(peer);
                }
            }
        }
        match decoded? {
            Some(frame) => Ok(Some(frame)),
            None if src.is_empty() => Ok(None),
            None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "bytes remaining on stream")),
        }
    }
}

impl Encoder<Bytes> for BytesCodec {
    type Error = io::Error;

    fn encode(&mut self, data: Bytes, buf: &mut BytesMut) -> Result<(), io::Error> {
        if self.obfs.is_some() {
            let framed = self.frame(&data)?;
            if let Some(obfs) = self.obfs.as_mut() {
                return obfs.encode_into(&framed, buf);
            }
        }
        if self.raw {
            buf.reserve(data.len());
            buf.put(data);
            return Ok(());
        }
        if data.len() <= 0x3F {
            buf.put_u8((data.len() << 2) as u8);
        } else if data.len() <= 0x3FFF {
            buf.put_u16_le((data.len() << 2) as u16 | 0x1);
        } else if data.len() <= 0x3FFFFF {
            let h = (data.len() << 2) as u32 | 0x2;
            buf.put_u16_le((h & 0xFFFF) as u16);
            buf.put_u8((h >> 16) as u8);
        } else if data.len() <= 0x3FFFFFFF {
            buf.put_u32_le((data.len() << 2) as u32 | 0x3);
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Overflow"));
        }
        buf.extend(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_codec1() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3F, 1);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        let buf_saved = buf.clone();
        assert_eq!(buf.len(), 0x3F + 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F);
            assert_eq!(res[0], 1);
        } else {
            panic!();
        }
        let mut codec2 = BytesCodec::new();
        let mut buf2 = BytesMut::new();
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[0..1]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[1..]);
        if let Ok(Some(res)) = codec2.decode(&mut buf2) {
            assert_eq!(res.len(), 0x3F);
            assert_eq!(res[0], 1);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec2() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        assert!(codec.encode("".into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 1);
        bytes.resize(0x3F + 1, 2);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3F + 2 + 2);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0);
        } else {
            panic!();
        }
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F + 1);
            assert_eq!(res[0], 2);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec3() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3F - 1, 3);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3F + 1 - 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3F - 1);
            assert_eq!(res[0], 3);
        } else {
            panic!();
        }
    }
    #[test]
    fn test_codec4() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFF, 4);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3FFF + 2);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFF);
            assert_eq!(res[0], 4);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec5() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFFFF, 5);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        assert_eq!(buf.len(), 0x3FFFFF + 3);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFFFF);
            assert_eq!(res[0], 5);
        } else {
            panic!();
        }
    }

    #[test]
    fn test_codec6() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let mut bytes: Vec<u8> = Vec::new();
        bytes.resize(0x3FFFFF + 1, 6);
        assert!(codec.encode(bytes.into(), &mut buf).is_ok());
        let buf_saved = buf.clone();
        assert_eq!(buf.len(), 0x3FFFFF + 4 + 1);
        if let Ok(Some(res)) = codec.decode(&mut buf) {
            assert_eq!(res.len(), 0x3FFFFF + 1);
            assert_eq!(res[0], 6);
        } else {
            panic!();
        }
        let mut codec2 = BytesCodec::new();
        let mut buf2 = BytesMut::new();
        buf2.extend(&buf_saved[0..1]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[1..6]);
        if let Ok(None) = codec2.decode(&mut buf2) {
        } else {
            panic!();
        }
        buf2.extend(&buf_saved[6..]);
        if let Ok(Some(res)) = codec2.decode(&mut buf2) {
            assert_eq!(res.len(), 0x3FFFFF + 1);
            assert_eq!(res[0], 6);
        } else {
            panic!();
        }
    }

    #[test]
    fn decode_large_frame_header_caps_preallocation() {
        let mut codec = BytesCodec::new();
        let mut buf = BytesMut::new();
        let n = 0x3FFFFFFFusize;
        const MAX_REASONABLE_CAPACITY: usize = MAX_PREALLOCATED_PAYLOAD_LEN * 4;

        buf.put_u32_le((n << 2) as u32 | 0x3);

        assert!(matches!(codec.decode(&mut buf), Ok(None)));
        assert!(buf.capacity() <= MAX_REASONABLE_CAPACITY);
    }

    #[test]
    fn obfs_roundtrip_through_codec() {
        let mut a = BytesCodec::new();
        let mut b = BytesCodec::new();
        a.obfs = Some(crate::obfs::Obfs::new(b"codec-test".to_vec()));
        b.obfs = Some(crate::obfs::Obfs::new(b"codec-test".to_vec()));
        let big = vec![7u8; 5000];
        let mut wire = BytesMut::new();
        a.encode(Bytes::from_static(b"hello"), &mut wire).unwrap();
        a.encode(Bytes::from_static(b"world"), &mut wire).unwrap();
        a.encode(Bytes::from(big.clone()), &mut wire).unwrap();
        // 逐字节喂入，验证分片解码。
        let mut buf = BytesMut::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for byte in wire.iter() {
            buf.extend_from_slice(&[*byte]);
            while let Some(f) = b.decode(&mut buf).unwrap() {
                got.push(f.to_vec());
            }
        }
        assert_eq!(got, vec![b"hello".to_vec(), b"world".to_vec(), big]);
    }

    #[test]
    fn eof_without_peer_handshake_marks_legacy_peer() {
        let peer = "203.0.113.77:21116";
        crate::obfs::clear_legacy_peers();
        let mut codec = BytesCodec::new_obfs_for(peer);
        let mut buf = BytesMut::new();
        // 对端一个字节都没回就断开
        let r = codec.decode_eof(&mut buf).unwrap();
        assert!(r.is_none());
        assert!(crate::obfs::is_legacy_peer(peer));
    }

    #[test]
    fn eof_after_partial_handshake_does_not_mark_legacy() {
        let peer = "203.0.113.78:21116";
        crate::obfs::clear_legacy_peers();
        let mut codec = BytesCodec::new_obfs_for(peer);
        let mut buf = BytesMut::from(&[1u8, 2, 3, 4][..]);
        let _ = codec.decode_eof(&mut buf);
        assert!(!crate::obfs::is_legacy_peer(peer), "收到过字节不算老服务器");
    }

    #[test]
    fn salt_forces_legacy_parser_to_close_fast() {
        let peer = "203.0.113.90:21116";
        crate::obfs::clear_legacy_peers();
        let mut obfs = BytesCodec::new_obfs_for(peer);
        let mut wire = BytesMut::new();
        obfs.encode(Bytes::from_static(b"hello"), &mut wire).unwrap();
        // 老服务器以原生帧头解析：首字节低位 0 → 1 字节头，帧长 1..=63
        let b0 = wire[0];
        assert_eq!(b0 & 0x3, 0, "首字节低 2 位必须为 0");
        let n = (b0 >> 2) as usize;
        assert!(n >= 1 && n <= 63, "帧长须落在 1..=63，实际 {}", n);
        // 于是它只需再凑 n 字节就抛给 protobuf → 报错断开，不会挂起等 1GB
        let mut legacy = BytesCodec::new();
        let got = legacy.decode(&mut wire.clone()).unwrap();
        assert!(got.is_some(), "老解析器应在现有字节内立刻产出一帧");
    }
}
