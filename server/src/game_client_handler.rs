use std::io;
use std::net::UdpSocket;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use blowfish::Blowfish;
use cipher::{BlockEncrypt, KeyInit};
use cipher::generic_array::GenericArray;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use tracing::{info, error};



#[derive(Debug)]
pub struct GameWorldState {
    pub last_session_id: u64,
    pub garage_tanks: Vec<String>,
    pub gold_balance: u32,
}



pub fn get_initial_world_state(username: &str, _bf_key: &[u8]) -> Option<GameWorldState> {
    info!("--> DB ACCESS MOCK: Запрос на получение полного состояния мира для пользователя {}...", username);
    info!("===============================================================");
    
    thread::sleep(Duration::from_millis(200)); 

    let state = GameWorldState {
        last_session_id: 12345,
        garage_tanks: vec!["T-72A".to_string(), "T-80U".to_string()],
        gold_balance: 1500,
    };
    
    info!("--> DB ACCESS MOCK: Успешно получено состояние: {:?}", state);
    
    Some(state)
}

pub fn build_official_ping_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() != 16 {
        return None;
    }
    let request_id = u32::from_le_bytes([req[7], req[8], req[9], req[10]]);
    let mut reply = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x05, 0x00, 0x00, 0x00];
    reply.extend_from_slice(&request_id.to_le_bytes());
    reply.push(0x00);
    update_prefix(&mut reply);
    Some(reply)
}

pub fn try_decrypt_login(packet: &[u8], key: &RsaPrivateKey) -> Option<(String, String, Vec<u8>)> {
    if packet.len() < 20 {
        return None;
    }
    let payload = &packet[6..];
    if payload.len() < 14 {
        return None;
    }
    let cursor = Cursor::new(&payload[14..]);
    let mut rsa_reader = RsaReader::new(cursor, key);
    let _flags = rsa_reader.read_u8().ok()?;
    let username = read_string_variable(&mut rsa_reader).ok()?;
    let password = read_string_variable(&mut rsa_reader).ok()?;
    let bf_key = read_blob_variable(&mut rsa_reader).ok()?;
    Some((username, password, bf_key))
}


pub fn build_login_success_reply(req: &[u8], bf_key: &[u8], world_state: &GameWorldState) -> Option<Vec<u8>> {
    if req.len() < 20 || bf_key.len() < 4 {
        return None;
    }
    let request_id = u32::from_le_bytes([req[5], req[6], req[7], req[8]]);

    let mut body = Vec::new();

    
    
    body.push(0x01); 
    body.extend_from_slice(&world_state.last_session_id.to_le_bytes());
    body.extend_from_slice(&world_state.gold_balance.to_le_bytes());
    
    info!("\n[DEBUG] --- World State Payload (Binary Representation) ---");
    info!("  Last Session ID: {} ({} байт)", world_state.last_session_id, 8);
    info!("  Gold Balance: {} ({} байт)", world_state.gold_balance, 4);
    info!("-------------------------------------------------------\n");


    
    body.extend_from_slice(&[127, 0, 0, 1]);
    body.extend_from_slice(&20016u16.to_be_bytes());
    body.extend_from_slice(&rand::random::<u32>().to_le_bytes());
    body.extend_from_slice(&rand::random::<[u8; 16]>());

    let encrypted = blowfish_encrypt(bf_key, &body)?;

    let mut reply = Vec::new();
    reply.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    reply.extend_from_slice(&[0x00, 0x00]);
    reply.push(0xFF);
    let len_pos = reply.len();
    reply.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    reply.extend_from_slice(&request_id.to_le_bytes());
    reply.extend_from_slice(&encrypted);
    let body_len = (reply.len() - len_pos - 4) as u32;
    reply[len_pos..len_pos + 4].copy_from_slice(&body_len.to_le_bytes());
    update_prefix(&mut reply);
    Some(reply)
}


pub fn run_udp_listener(socket: UdpSocket, private_key: Arc<RsaPrivateKey>) -> io::Result<()> {
    let mut buf = [0u8; 4096];
    info!("UDP Listener запущен и слушает порт 20016...");

    loop {
        match socket.recv_from(&mut buf) {
            Ok((len, src)) => {
                info!("RX {} bytes from {}", len, src);

               
                if len == 16 {
                    if let Some(reply) = build_official_ping_reply(&buf[..len]) {
                        let _ = socket.send_to(&reply, src)?;
                        info!("Ping reply to {}", src);
                    }
                }

                
                if let Some((username, _, bf_key)) = try_decrypt_login(&buf[..len], &private_key) {
                    
                    if let Some(world_state) = get_initial_world_state(&username, &bf_key) {
                        
                        if let Some(reply) = build_login_success_reply(&buf[..len], &bf_key, &world_state) {
                            info!("Sending {} bytes LoginSuccess (World State Included)", reply.len());
                            let _ = socket.send_to(&reply, src)?;
                            info!("Sent LoginSuccess to {}", src);

                            
                            
                            
                            
                            let heartbeat_interval = Duration::from_secs(5);
                            let heartbeat_packet: Vec<u8> = vec![0xAA, 0xBB, 0xCC, 0xDD]; 
                            
                            info!("--- режим Heartbeat/Keep-Alive для {} ---", src);
                            
                            
                            let mut heartbeat_timer = std::time::Instant::now();
                            while heartbeat_timer.elapsed() < Duration::from_secs(15) {
                                thread::sleep(heartbeat_interval);
                                let _ = socket.send_to(&heartbeat_packet, src)?;
                                info!("*** ОТПРАВЛЕН Heartbeat Packet для {}", src);
                            }
                            info!("--- Цикл Heartbeat завершен. ---");
                        } else {
                            error!("Ошибка: Не удалось собрать ответ LoginSuccess. Проверьте протокол.");
                        }
                    } else {
                        error!("КРИТИЧЕСКАЯ ОШИБКА: Не удалось получить состояние мира. Проверьте логику get_initial_world_state.");
                    }
                }
            }
            Err(e) => {
                error!("Ошибка приема данных UDP: {}. Повторная попытка...", e);
            }
        }
    }
}


fn blowfish_encrypt(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let bf: Blowfish<byteorder::BigEndian> = Blowfish::new_from_slice(key).ok()?;
    let mut out = Vec::new();
    let mut prev_clear = [0u8; 8];
    let mut pos = 0;
    while pos < data.len() {
        let mut clear = [0u8; 8];
        let rem = (data.len() - pos).min(8);
        clear[..rem].copy_from_slice(&data[pos..pos + rem]);
        let mut xored = [0u8; 8];
        for i in 0..8 {
            xored[i] = clear[i] ^ prev_clear[i];
        }
        let mut enc = GenericArray::clone_from_slice(&xored);
        bf.encrypt_block(&mut enc);
        out.extend_from_slice(enc.as_slice());
        prev_clear = clear;
        pos += 8;
    }
    Some(out)
}

fn update_prefix(packet: &mut [u8]) {
    if packet.len() < 12 {
        return;
    }
    let p0 = u32::from_le_bytes(packet[4..8].try_into().unwrap());
    let p1 = u32::from_le_bytes(packet[8..12].try_into().unwrap());
    let a = 0u32.wrapping_add(p0).wrapping_add(p1);
    let b = a << 13;
    let c = (b ^ a) >> 17;
    let d = c ^ b ^ a ^ ((c ^ b ^ a) << 5);
    packet[..4].copy_from_slice(&d.to_le_bytes());
}

struct RsaReader<'a, R: io::Read> {
    inner: R,
    key: &'a RsaPrivateKey,
    cipher_block: Box<[u8]>,
    clear_block: Vec<u8>,
    clear_pos: usize,
}

impl<'a, R: io::Read> RsaReader<'a, R> {
    fn new(inner: R, key: &'a RsaPrivateKey) -> Self {
        Self {
            inner,
            key,
            cipher_block: vec![0; key.size()].into_boxed_slice(),
            clear_block: Vec::new(),
            clear_pos: 0,
        }
    }
}

impl<'a, R: io::Read> io::Read for RsaReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.clear_pos >= self.clear_block.len() {
            match self.inner.read_exact(&mut self.cipher_block) {
                Ok(()) => {
                    self.clear_block = self
                        .key
                        .decrypt(Oaep::new::<Sha1>(), &self.cipher_block)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "RSA decrypt failed"))?;
                    self.clear_pos = 0;
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
        }
        let remaining = self.clear_block.len() - self.clear_pos;
        let len = buf.len().min(remaining);
        buf[..len].copy_from_slice(&self.clear_block[self.clear_pos..][..len]);
        self.clear_pos += len;
        Ok(len)
    }
}

fn read_string_variable(r: &mut dyn io::Read) -> io::Result<String> {
    let len = r.read_u8()? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_blob_variable(r: &mut dyn io::Read) -> io::Result<Vec<u8>> {
    let len = r.read_u8()? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}
