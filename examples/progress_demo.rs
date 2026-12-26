//! Fake transfer to look at the terminal output: cargo run --example progress_demo [plain]
use inter_gdrive::progress::{init_logging, Display, Method, Progress, Side};
use rand::Rng;
use std::{sync::Arc, time::Duration};

async fn pause(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

async fn copy(progress: Arc<Progress>, i: u64, size: u64) {
    let names = [
        "Photos/2024/写真 日本旅行",
        "Work/Reports/Quarterly numbers and a very long folder name/report",
        "bad\x1b[31m\nname",
    ];
    let path = format!("{}-{i}.bin", names[i as usize % names.len()]);
    let mut method = if i % 3 == 0 { Method::Stream } else { Method::Server };
    let file = progress.begin_file(&path, size, method);
    if method == Method::Server {
        let ms = rand::thread_rng().gen_range(300..1800);
        pause(ms).await;
        if i % 10 == 1 {
            tracing::warn!("google copy refused, streaming instead: {path}");
            progress.retry();
            method = Method::Stream;
            file.set_method(method);
        }
    }
    if method == Method::Stream {
        let steps = rand::thread_rng().gen_range(10..40);
        for step in 0..steps {
            pause(40).await;
            file.inc(size / steps);
            if i % 9 == 0 && step == steps / 2 {
                progress.throttle();
                file.set_position(size / 4);
            }
        }
    }
    if i == 33 {
        tracing::error!("could not copy {path}: storage quota exceeded");
        return file.failed();
    }
    tracing::info!("copied {path}");
    file.done();
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let plain = std::env::args().any(|a| a == "plain");
    let progress = Progress::new(if plain { Display::Plain } else { Display::Bars });
    init_logging(progress.clone(), 0, None)?;

    for i in 0..20 {
        progress.scanned(Side::Source, 3, 60 + i);
        progress.scanned(Side::Destination, 1, 17);
        pause(40).await;
    }
    progress.phase("Sharing 3 folders with the destination account");
    pause(400).await;
    progress.add_up_to_date(340);
    progress.add_skipped(2);

    let sizes: Vec<u64> = (0..60).map(|_| rand::thread_rng().gen_range(0..200u64 << 20)).collect();
    progress.start_transfer(60, sizes.iter().sum());
    let slots = Arc::new(tokio::sync::Semaphore::new(14));
    let mut tasks = Vec::new();
    for (i, size) in sizes.into_iter().enumerate() {
        let (progress, slots) = (progress.clone(), slots.clone());
        tasks.push(tokio::spawn(async move {
            let _slot = slots.acquire_owned().await;
            copy(progress, i as u64, size).await;
        }));
    }
    for task in tasks {
        task.await?;
    }
    progress.phase("Removing temporary sharing");
    pause(400).await;
    progress.finish(true);
    Ok(())
}
