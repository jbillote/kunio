//! Control channel opcodes and packet parsing

pub(crate) const OP_CONTROL_SOFT_RESET_V1: u8 = 3;
pub(crate) const OP_CONTROL_V1: u8 = 4;
pub(crate) const OP_ACK_V1: u8 = 5;
pub(crate) const OP_DATA_V1: u8 = 6;
pub(crate) const OP_HARD_RESET_CLIENT_V2: u8 = 7;
pub(crate) const OP_HARD_RESET_SERVER_V2: u8 = 8;
pub(crate) const OP_DATA_V2: u8 = 9;

pub(crate) struct Control {
    pub(crate) opcode: u8,
    pub(crate) sid: [u8; 8],
    pub(crate) acks: Vec<u32>,
    pub(crate) pid: Option<u32>,
    pub(crate) payload: Vec<u8>,
}

pub(crate) fn parse_control(p: &[u8]) -> Option<Control> {
    if p.len() < 10 {
        return None;
    }

    let opcode = p[0] >> 3;
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&p[1..9]);
    let ack_len = p[9] as usize;
    let mut off = 10;
    let mut acks = Vec::with_capacity(ack_len);

    for _ in 0..ack_len {
        let b = p.get(off..off + 4)?;
        acks.push(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        off += 4;
    }

    if ack_len > 0 {
        off += 8;
    }

    let pid = if opcode != OP_ACK_V1 {
        let b = p.get(off..off + 4)?;
        off += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    } else {
        None
    };

    Some(Control {
        opcode,
        sid,
        acks,
        pid,
        payload: p.get(off..)?.to_vec(),
    })
}
