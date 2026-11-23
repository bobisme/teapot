use teapot_spike_h2::{bounds_evidence, lab_run, loopback_run, representative_headers_frame};

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (client, server, report) = lab_run(0x32_45, 8, 4);
    let repeat = lab_run(0x32_45, 8, 4);
    println!(
        "lab seed={} steps={} fingerprint={:016x} quiescent={} exact_repeat={}",
        report.seed,
        report.steps_total,
        report.trace_fingerprint,
        report.quiescent,
        client == repeat.0
            && server == repeat.1
            && report.steps_total == repeat.2.steps_total
            && report.trace_fingerprint == repeat.2.trace_fingerprint
    );
    println!(
        "race frames={} bytes={} outer_poll_writes={}",
        client.batch_frames, client.batch_bytes, client.batch_poll_writes
    );
    if let Some(raw) = representative_headers_frame(&client) {
        println!(
            "raw HEADERS stream={} payload_len={} flags=0x{:02x} hpack={}",
            raw.stream_id,
            raw.payload_len,
            raw.flags,
            raw.payload_hex()
        );
    }
    println!(
        "server header order={:?}",
        server.received_header_orders[0].1
    );

    let bounds = bounds_evidence()?;
    println!("bounds={bounds:#?}");

    let bench = loopback_run(20_000, 50)?;
    println!(
        "loopback requests={} in_flight=50 elapsed_ms={:.3} req_s={:.0}",
        bench.requests,
        bench.elapsed.as_secs_f64() * 1000.0,
        bench.requests_per_second
    );
    Ok(())
}
