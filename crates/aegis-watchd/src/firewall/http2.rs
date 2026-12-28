//! What gRPC needs of HTTP/2, for a single client: the daemon of OpenSnitch.
//!
//! The usual library does not work with it. The daemon introduces itself with the path of the
//! socket (`:authority: ///tmp/osui.sock`), which is not a host, and `h2` rejects every request.
use flate2::read::GzDecoder;
use loona_hpack::Decoder;
use std::collections::BTreeMap;
use std::io::{self, BufReader, Error, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// The one that the protocol starts with, and the largest that is accepted here.
const FRAME: usize = 16 * 1024;
const FIRST_WINDOW: i64 = 65_535;
/// What the client can send without waiting. Its statistics are around 100 KiB.
const WINDOW: u32 = 1024 * 1024;
/// With all its rules, the first message is the longest.
const LONGEST_MESSAGE: usize = 32 * 1024 * 1024;
const LONGEST_HEADERS: usize = 64 * 1024;
/// How much of the headers has to be remembered: what the protocol starts with.
const HEADER_TABLE: usize = 4096;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

const SETTING_STREAMS: u16 = 3;
const SETTING_WINDOW: u16 = 4;
const SETTING_FRAME: u16 = 5;

pub trait Service {
    /// A whole message has arrived. It can be answered now or later, from any thread.
    fn call(&self, method: &str, message: &[u8], call: Call);
}

/// Where to answer.
#[derive(Clone)]
pub struct Call {
    output: Arc<Mutex<Output>>,
    stream: u32,
}

impl Call {
    /// Tells the client that it is attended, before there is anything to say.
    pub fn open(&self) -> bool {
        self.write(|_| {})
    }

    /// One more message, without ending. `false` if the client no longer waits.
    pub fn send(&self, message: &[u8]) -> bool {
        self.write(|stream| stream.push(message))
    }

    /// The only message, or the last one. `false` if the client no longer waits.
    pub fn finish(&self, message: &[u8]) -> bool {
        self.write(|stream| {
            stream.push(message);
            stream.trailers = Some(trailers(0, ""));
        })
    }

    pub fn fail(&self, code: u8, reason: &str) -> bool {
        self.write(|stream| stream.trailers = Some(trailers(code, reason)))
    }

    fn write(&self, change: impl FnOnce(&mut Stream)) -> bool {
        lock(&self.output).write(self.stream, change)
    }
}

fn lock(output: &Mutex<Output>) -> MutexGuard<'_, Output> {
    output.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What has not been sent yet of an answer.
struct Stream {
    window: i64,
    started: bool,
    queue: Vec<u8>,
    trailers: Option<Vec<u8>>,
}

impl Stream {
    fn push(&mut self, message: &[u8]) {
        self.queue.push(0); // not compressed
        self.queue
            .extend_from_slice(&(message.len() as u32).to_be_bytes());
        self.queue.extend_from_slice(message);
    }
}

struct Output {
    socket: UnixStream,
    window: i64,
    first_window: i64,
    frame: usize,
    streams: BTreeMap<u32, Stream>,
}

impl Output {
    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(9 + payload.len());
        bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        bytes.extend_from_slice(&[kind, flags]);
        bytes.extend_from_slice(&stream.to_be_bytes());
        bytes.extend_from_slice(payload);
        self.socket.write_all(&bytes)
    }

    fn write(&mut self, id: u32, change: impl FnOnce(&mut Stream)) -> bool {
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        change(stream);
        let sent = self.flush(id);
        if sent.is_err() {
            // Whoever reads from it finds out.
            let _ = self.socket.shutdown(Shutdown::Both);
        }
        sent.is_ok()
    }

    /// Sends what fits in the windows of the client.
    fn flush(&mut self, id: u32) -> io::Result<()> {
        loop {
            let (window, frame) = (self.window, self.frame);
            let Some(stream) = self.streams.get_mut(&id) else {
                return Ok(());
            };
            if !stream.started {
                stream.started = true;
                self.frame(HEADERS, END_HEADERS, id, &response_headers())?;
            } else if !stream.queue.is_empty() {
                let room = window.min(stream.window).max(0) as usize;
                let size = room.min(frame).min(stream.queue.len());
                if size == 0 {
                    return Ok(());
                }
                let part: Vec<u8> = stream.queue.drain(..size).collect();
                stream.window -= size as i64;
                self.window -= size as i64;
                self.frame(DATA, 0, id, &part)?;
            } else if let Some(trailers) = stream.trailers.take() {
                self.streams.remove(&id);
                return self.frame(HEADERS, END_HEADERS | END_STREAM, id, &trailers);
            } else {
                return Ok(());
            }
        }
    }

    fn flush_all(&mut self) -> io::Result<()> {
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        ids.into_iter().try_for_each(|id| self.flush(id))
    }
}

/// Without compressing nor asking the client to remember it.
fn header(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0);
    for text in [name, value] {
        let text = &text.as_bytes()[..text.len().min(126)]; // the length has to fit in 7 bits
        block.push(text.len() as u8);
        block.extend_from_slice(text);
    }
}

fn response_headers() -> Vec<u8> {
    let mut block = vec![0x88]; // `:status: 200`, which every client knows by its number
    header(&mut block, "content-type", "application/grpc");
    block
}

fn trailers(code: u8, reason: &str) -> Vec<u8> {
    let mut block = Vec::new();
    header(&mut block, "grpc-status", &code.to_string());
    if !reason.is_empty() {
        header(&mut block, "grpc-message", reason);
    }
    block
}

fn broken(reason: &str) -> Error {
    Error::new(ErrorKind::InvalidData, reason)
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

impl Frame {
    fn read(input: &mut impl Read) -> io::Result<Self> {
        let mut head = [0; 9];
        input.read_exact(&mut head)?;
        let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        if size > FRAME {
            return Err(broken("a frame is too long"));
        }
        let mut payload = vec![0; size];
        input.read_exact(&mut payload)?;
        Ok(Self {
            kind: head[3],
            flags: head[4],
            stream: u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff,
            payload,
        })
    }

    /// Without the padding nor the priority.
    fn content(&self) -> io::Result<&[u8]> {
        let mut content = self.payload.as_slice();
        if self.flags & PADDED != 0 {
            let (&padding, rest) = content.split_first().ok_or_else(|| broken("no padding"))?;
            let size = rest.len().checked_sub(padding.into());
            content = &rest[..size.ok_or_else(|| broken("too much padding"))?];
        }
        if self.kind == HEADERS && self.flags & PRIORITY != 0 {
            content = content.get(5..).ok_or_else(|| broken("no priority"))?;
        }
        Ok(content)
    }

    fn number(&self) -> io::Result<u32> {
        let bytes = self
            .payload
            .first_chunk()
            .filter(|_| self.payload.len() == 4);
        bytes
            .map(|bytes| u32::from_be_bytes(*bytes) & 0x7fff_ffff)
            .ok_or_else(|| broken("a frame has another size"))
    }
}

/// What has arrived of a request.
struct Request {
    method: String,
    body: Vec<u8>,
    /// Received since the client was last told that it can go on.
    unconfirmed: u32,
}

impl Request {
    /// The next whole message.
    fn message(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some((&[compressed, a, b, c, d], rest)) = self.body.split_first_chunk() else {
            return Ok(None);
        };
        let size = u32::from_be_bytes([a, b, c, d]) as usize;
        if compressed > 1 || size > LONGEST_MESSAGE {
            return Err(broken("a message is too long"));
        }
        if rest.len() < size {
            return Ok(None);
        }
        let message = match compressed {
            0 => rest[..size].to_vec(),
            _ => decompress(&rest[..size])?,
        };
        self.body.drain(..5 + size);
        Ok(Some(message))
    }
}

/// The daemon sends its alerts with gzip, whatever this says that it understands.
fn decompress(message: &[u8]) -> io::Result<Vec<u8>> {
    let mut plain = Vec::new();
    let longest = LONGEST_MESSAGE as u64;
    let read = GzDecoder::new(message)
        .take(longest + 1)
        .read_to_end(&mut plain)?;
    if read > LONGEST_MESSAGE {
        return Err(broken("a message is too long"));
    }
    Ok(plain)
}

struct Input<'a> {
    output: Arc<Mutex<Output>>,
    service: &'a dyn Service,
    decoder: Decoder<'static>,
    requests: BTreeMap<u32, Request>,
    /// Those that go on in another frame.
    headers: Option<(u32, u8, Vec<u8>)>,
    unconfirmed: u32,
}

/// Attends the client until it leaves.
pub fn serve(socket: UnixStream, service: &dyn Service) -> io::Result<()> {
    socket.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut input = BufReader::with_capacity(2 * FRAME, socket.try_clone()?);
    let mut preface = [0; PREFACE.len()];
    input.read_exact(&mut preface)?;
    if &preface != PREFACE {
        return Err(broken("it does not speak HTTP/2"));
    }
    let mut output = Output {
        socket,
        window: FIRST_WINDOW,
        first_window: FIRST_WINDOW,
        frame: FRAME,
        streams: BTreeMap::new(),
    };
    let mut settings = Vec::new();
    for (setting, value) in [(SETTING_STREAMS, 100), (SETTING_WINDOW, WINDOW)] {
        settings.extend_from_slice(&setting.to_be_bytes());
        settings.extend_from_slice(&value.to_be_bytes());
    }
    output.frame(SETTINGS, 0, 0, &settings)?;
    output.frame(WINDOW_UPDATE, 0, 0, &WINDOW.to_be_bytes())?;
    let mut decoder = Decoder::new();
    decoder.set_max_allowed_table_size(HEADER_TABLE);
    let mut connection = Input {
        output: Arc::new(Mutex::new(output)),
        service,
        decoder,
        requests: BTreeMap::new(),
        headers: None,
        unconfirmed: 0,
    };
    let ended = loop {
        let frame = match Frame::read(&mut input) {
            Ok(frame) => frame,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break Ok(()),
            Err(e) => break Err(e),
        };
        if let Err(e) = connection.receive(&frame) {
            break Err(e);
        }
    };
    // Whoever still has something to answer finds out that nobody waits.
    let mut output = lock(&connection.output);
    output.streams.clear();
    let _ = output.socket.shutdown(Shutdown::Both);
    ended
}

impl Input<'_> {
    fn receive(&mut self, frame: &Frame) -> io::Result<()> {
        if self.headers.is_some() && frame.kind != CONTINUATION {
            return Err(broken("the headers are not complete"));
        }
        match frame.kind {
            DATA => self.data(frame)?,
            HEADERS => {
                let block = frame.content()?.to_vec();
                self.headers = Some((frame.stream, frame.flags, block));
                self.end_headers(frame.flags)?;
            }
            CONTINUATION => {
                match &mut self.headers {
                    Some((stream, _, block))
                        if *stream == frame.stream
                            && block.len() + frame.payload.len() <= LONGEST_HEADERS =>
                    {
                        block.extend_from_slice(&frame.payload);
                    }
                    _ => return Err(broken("these headers belong to nothing")),
                }
                self.end_headers(frame.flags)?;
            }
            RST_STREAM => {
                self.requests.remove(&frame.stream);
                lock(&self.output).streams.remove(&frame.stream);
            }
            SETTINGS if frame.flags & ACK == 0 => self.settings(&frame.payload)?,
            PING if frame.flags & ACK == 0 => {
                lock(&self.output).frame(PING, ACK, 0, &frame.payload)?;
            }
            WINDOW_UPDATE => {
                let more = i64::from(frame.number()?);
                let mut output = lock(&self.output);
                if frame.stream == 0 {
                    output.window += more;
                    output.flush_all()?;
                } else if let Some(stream) = output.streams.get_mut(&frame.stream) {
                    stream.window += more;
                    output.flush(frame.stream)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn end_headers(&mut self, flags: u8) -> io::Result<()> {
        if flags & END_HEADERS == 0 {
            return Ok(());
        }
        let Some((id, flags, block)) = self.headers.take() else {
            return Ok(());
        };
        // All of them have to be read: each one can change how the next ones are written.
        let fields = self.decoder.decode(&block);
        let fields = fields.map_err(|_| broken("the headers cannot be read"))?;
        if !self.requests.contains_key(&id) {
            let path = fields.iter().find(|(name, _)| name == b":path");
            let path = path.map(|(_, value)| String::from_utf8_lossy(value));
            let path = path.ok_or_else(|| broken("a request has no path"))?;
            let method = path.rsplit('/').next().unwrap_or_default().to_owned();
            let mut output = lock(&self.output);
            let stream = Stream {
                window: output.first_window,
                started: false,
                queue: Vec::new(),
                trailers: None,
            };
            output.streams.insert(id, stream);
            let request = Request {
                method,
                body: Vec::new(),
                unconfirmed: 0,
            };
            self.requests.insert(id, request);
        }
        if flags & END_STREAM != 0 {
            self.requests.remove(&id);
        }
        Ok(())
    }

    fn data(&mut self, frame: &Frame) -> io::Result<()> {
        let size = frame.payload.len() as u32;
        self.unconfirmed += size;
        if self.unconfirmed >= WINDOW / 4 {
            let size = std::mem::take(&mut self.unconfirmed).to_be_bytes();
            lock(&self.output).frame(WINDOW_UPDATE, 0, 0, &size)?;
        }
        let Some(request) = self.requests.get_mut(&frame.stream) else {
            return Ok(()); // it was cancelled
        };
        request.body.extend_from_slice(frame.content()?);
        request.unconfirmed += size;
        if request.unconfirmed >= WINDOW / 4 {
            let size = std::mem::take(&mut request.unconfirmed).to_be_bytes();
            lock(&self.output).frame(WINDOW_UPDATE, 0, frame.stream, &size)?;
        }
        while let Some(message) = request.message()? {
            let call = Call {
                output: Arc::clone(&self.output),
                stream: frame.stream,
            };
            self.service.call(&request.method, &message, call);
        }
        if frame.flags & END_STREAM != 0 {
            self.requests.remove(&frame.stream);
        }
        Ok(())
    }

    fn settings(&mut self, payload: &[u8]) -> io::Result<()> {
        let mut output = lock(&self.output);
        for &[a, b, c, d, e, f] in payload.as_chunks().0 {
            let value = u32::from_be_bytes([c, d, e, f]);
            match u16::from_be_bytes([a, b]) {
                SETTING_WINDOW => {
                    let change = i64::from(value) - output.first_window;
                    output.first_window += change;
                    for stream in output.streams.values_mut() {
                        stream.window += change;
                    }
                }
                SETTING_FRAME => output.frame = (value as usize).clamp(FRAME, 64 * FRAME),
                _ => {}
            }
        }
        output.frame(SETTINGS, ACK, 0, &[])?;
        output.flush_all()
    }
}

#[cfg(test)]
#[path = "http2_tests.rs"]
mod tests;
