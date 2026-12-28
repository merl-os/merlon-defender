use super::*;

#[test]
fn it_only_listens_where_the_daemon_looks() {
    let at = |address: &str| {
        address_of(&serde_json::json!({"Server": {"Address": address}}).to_string())
    };
    assert_eq!(at("unix:///tmp/osui.sock"), Some("/tmp/osui.sock".into()));
    assert_eq!(at("unix:/run/a.sock"), Some("/run/a.sock".into()));
    assert_eq!(at("127.0.0.1:50051"), None);
    assert_eq!(at("unix:"), None);
    assert_eq!(address_of(""), None);
    assert_eq!(address_of("{}"), None);
}

#[test]
fn it_does_not_take_the_place_of_who_is_asking() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("ui.sock");
    let sockets = || fs::read_to_string("/proc/net/unix").unwrap();
    assert!(!is_attended(&sockets(), &path));
    let other = UnixListener::bind(&path).unwrap();
    assert!(is_attended(&sockets(), &path));
    drop(other); // it leaves the file behind
    // The other tests start programs, which have it for a moment too.
    let tries = (0..100).find(|_| {
        thread::sleep(Duration::from_millis(20));
        !is_attended(&sockets(), &path)
    });
    assert!(tries.is_some());
    let own = claim(&path).unwrap();
    assert!(is_attended(&sockets(), &path));
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    drop(own);

    fs::remove_file(&path).unwrap();
    fs::write(&path, "something else").unwrap();
    assert!(claim(&path).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "something else");
}

#[test]
fn it_leaves_when_another_program_takes_the_socket_and_only_talks_to_root() {
    use std::io::Read;
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("ui.sock");
    let listener = claim(&path).unwrap();
    let (events, received) = channel();
    let attending = {
        let path = path.clone();
        thread::spawn(move || attend(listener, &path, &Arc::new(Daemon::default()), &events))
    };
    if !rustix::process::geteuid().is_root() {
        let mut socket = UnixStream::connect(&path).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0); // it hangs up
    }
    fs::remove_file(&path).unwrap();
    let _other = UnixListener::bind(&path).unwrap();
    attending.join().unwrap();
    assert!(received.try_recv().is_err());
}
