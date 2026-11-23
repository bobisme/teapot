fn main() {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || tx.send("baseline").expect("receiver remains open"));
    println!("{}", rx.recv().expect("worker replies"));
}
