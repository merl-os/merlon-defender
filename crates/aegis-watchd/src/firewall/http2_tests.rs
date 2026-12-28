use super::*;
use std::thread::{self, JoinHandle};

/// Answers like the interface of the firewall would.
struct Echo;

impl Service for Echo {
    fn call(&self, method: &str, message: &[u8], call: Call) {
        match method {
            "Echo" => assert!(call.finish(message)),
            "Later" => {
                let message = message.to_vec();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(50));
                    call.finish(&message)
                });
            }
            "Twice" => assert!(call.open() && call.send(message) && call.send(message)),
            _ => assert!(call.fail(12, "Unknown")),
        }
    }
}

struct Client {
    socket: UnixStream,
    server: Option<JoinHandle<io::Result<()>>>,
}

impl Client {
    fn new() -> Self {
        let (socket, other) = UnixStream::pair().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server = Some(thread::spawn(move || serve(other, &Echo)));
        let mut client = Self { socket, server };
        client.socket.write_all(PREFACE).unwrap();
        client.frame(SETTINGS, 0, 0, &[]);
        client
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let size = &(payload.len() as u32).to_be_bytes()[1..];
        let head = [size, &[kind, flags], &stream.to_be_bytes()].concat();
        self.socket.write_all(&[&head, payload].concat()).unwrap();
    }

    fn request(&mut self, stream: u32, method: &str) {
        let mut block = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", &*format!("/protocol.UI/{method}")),
            (":authority", "///tmp/osui.sock"), // what h2 rejects
            ("content-type", "application/grpc"),
        ] {
            header(&mut block, name, value);
        }
        self.frame(HEADERS, END_HEADERS, stream, &block);
    }

    fn message(&mut self, stream: u32, flags: u8, message: &[u8]) {
        let size = (message.len() as u32).to_be_bytes();
        let whole = [&[0][..], &size, message].concat();
        let parts = whole.chunks(FRAME).count();
        for (i, part) in whole.chunks(FRAME).enumerate() {
            let flags = if i + 1 == parts { flags } else { 0 };
            self.frame(DATA, flags, stream, part);
        }
    }

    /// The next frame that is not about the connection.
    fn next(&mut self) -> Frame {
        loop {
            let frame = Frame::read(&mut self.socket).unwrap();
            if !matches!(frame.kind, SETTINGS | WINDOW_UPDATE) {
                return frame;
            }
        }
    }

    /// The answer of a request: its bytes and its last headers.
    fn answer(&mut self, stream: u32) -> (Vec<u8>, String) {
        let mut body = Vec::new();
        loop {
            let frame = self.next();
            assert_eq!(frame.stream, stream);
            if frame.kind == DATA {
                body.extend_from_slice(&frame.payload);
            } else if frame.flags & END_STREAM != 0 {
                return (body, String::from_utf8_lossy(&frame.payload).into_owned());
            }
        }
    }

    fn leave(mut self) -> io::Result<()> {
        self.socket.shutdown(Shutdown::Both).unwrap();
        self.server.take().unwrap().join().unwrap()
    }
}

#[test]
fn each_request_has_its_answer() {
    let mut client = Client::new();
    client.request(1, "Echo");
    client.message(1, END_STREAM, b"hello");
    let (body, trailers) = client.answer(1);
    assert_eq!(body, b"\0\0\0\0\x05hello");
    assert!(trailers.contains("grpc-status\x010"), "{trailers:?}");

    client.request(3, "Nothing");
    client.message(3, END_STREAM, b"");
    let (body, trailers) = client.answer(3);
    assert!(body.is_empty());
    assert!(trailers.contains("grpc-status\x0212"), "{trailers:?}");
    client.leave().unwrap();
}

#[test]
fn an_alert_comes_compressed() {
    use flate2::{Compression, write::GzEncoder};
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"hello").unwrap();
    let packed = encoder.finish().unwrap();
    let whole = |body: &[u8]| [&[1][..], &(body.len() as u32).to_be_bytes(), body].concat();
    let mut client = Client::new();
    client.request(1, "Echo");
    client.frame(DATA, END_STREAM, 1, &whole(&packed));
    assert_eq!(client.answer(1).0, b"\0\0\0\0\x05hello");
    client.request(3, "Echo");
    client.frame(DATA, END_STREAM, 3, &whole(b"not gzip"));
    assert!(client.server.take().unwrap().join().unwrap().is_err());
}

#[test]
fn a_question_does_not_keep_the_others_waiting() {
    let mut client = Client::new();
    client.request(1, "Later");
    client.message(1, END_STREAM, b"slow");
    client.request(3, "Echo");
    client.message(3, END_STREAM, b"fast");
    assert_eq!(client.answer(3).0, b"\0\0\0\0\x04fast");
    assert_eq!(client.answer(1).0, b"\0\0\0\0\x04slow");
    client.leave().unwrap();
}

#[test]
fn an_open_channel_carries_several_messages() {
    let mut client = Client::new();
    client.request(1, "Twice");
    for _ in 0..2 {
        client.message(1, 0, b"on");
        let mut body = Vec::new();
        while body.len() < 14 {
            let frame = client.next();
            assert_eq!(frame.flags & END_STREAM, 0);
            if frame.kind == DATA {
                body.extend(frame.payload);
            }
        }
        assert_eq!(body, b"\0\0\0\0\x02on\0\0\0\0\x02on");
    }
    client.leave().unwrap();
}

#[test]
fn long_messages_wait_for_room() {
    let mut client = Client::new();
    let long: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
    client.request(1, "Echo");
    client.message(1, END_STREAM, &long);
    let mut body = Vec::new();
    while body.len() < FIRST_WINDOW as usize {
        let frame = client.next();
        if frame.kind == DATA {
            body.extend(frame.payload);
        }
    }
    assert_eq!(body.len(), FIRST_WINDOW as usize); // no more until there is room
    client.frame(PING, 0, 0, b"are you?");
    let pong = client.next();
    assert_eq!((pong.kind, pong.flags), (PING, ACK));
    client.frame(WINDOW_UPDATE, 0, 0, &1_000_000u32.to_be_bytes());
    client.frame(WINDOW_UPDATE, 0, 1, &1_000_000u32.to_be_bytes());
    body.extend(client.answer(1).0);
    assert!(body[5..] == long);
    client.leave().unwrap();
}

#[test]
fn headers_can_come_in_parts_and_compressed() {
    let mut client = Client::new();
    // From RFC 7541, C.4.1, but for the path: `:method: GET` and a Huffman authority to remember.
    let mut block = vec![0x82, 0x86];
    block.extend(*b"\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff");
    header(&mut block, ":path", "/protocol.UI/Echo");
    let (first, second) = block.split_at(9);
    client.frame(HEADERS, 0, 1, first);
    client.frame(CONTINUATION, END_HEADERS, 1, second);
    client.message(1, END_STREAM, b"a");
    assert_eq!(client.answer(1).0, b"\0\0\0\0\x01a");

    // Padded, with a priority, and with that authority by its number.
    let mut block = vec![3, 0, 0, 0, 0, 16, 0x82, 0x86, 0xbe];
    header(&mut block, ":path", "/protocol.UI/Echo");
    block.extend([0; 3]);
    client.frame(HEADERS, END_HEADERS | PADDED | PRIORITY, 3, &block);
    client.message(3, END_STREAM, b"b");
    assert_eq!(client.answer(3).0, b"\0\0\0\0\x01b");
    client.leave().unwrap();
}

#[test]
fn nobody_waits_for_a_cancelled_question() {
    let (socket, _other) = UnixStream::pair().unwrap();
    let output = Arc::new(Mutex::new(Output {
        socket,
        window: FIRST_WINDOW,
        first_window: FIRST_WINDOW,
        frame: FRAME,
        streams: BTreeMap::new(),
    }));
    let call = Call { output, stream: 1 };
    assert!(!call.finish(b"late"));
    assert!(!call.fail(4, "late"));
}

#[test]
fn what_is_not_http2_is_left() {
    for bytes in [
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        [PREFACE.as_slice(), &[0xff; 9]].concat(), // a frame of 16 MiB
        [PREFACE.as_slice(), &[0, 0, 0, CONTINUATION, 0, 0, 0, 0, 1]].concat(),
        [
            PREFACE.as_slice(),
            &[0, 0, 1, HEADERS, PADDED, 0, 0, 0, 1, 9],
        ]
        .concat(),
        [
            PREFACE.as_slice(),
            &[0, 0, 1, HEADERS, END_HEADERS, 0, 0, 0, 1, 0xff],
        ]
        .concat(),
        [
            PREFACE.as_slice(),
            &[0, 0, 1, WINDOW_UPDATE, 0, 0, 0, 0, 0, 9],
        ]
        .concat(),
    ] {
        let (mut socket, other) = UnixStream::pair().unwrap();
        socket.write_all(&bytes).unwrap();
        assert!(serve(other, &Echo).is_err(), "{bytes:?}");
    }
}
