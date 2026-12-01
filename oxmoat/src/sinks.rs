//! Event sinks: JSON Lines to stdout and/or files (DESIGN §8).

use std::fs::OpenOptions;
use std::io::{self, Write};

use anyhow::{bail, Context, Result};
use oxmoat_core::config::EventFormat;
use oxmoat_core::event::{tetragon, Event};
use oxmoat_core::policy::Output;

pub struct Sink {
    writers: Vec<Box<dyn Write + Send>>,
    format: EventFormat,
}

impl Sink {
    pub fn new(outputs: &[Output], format: EventFormat) -> Result<Self> {
        let mut writers: Vec<Box<dyn Write + Send>> = Vec::new();
        for output in outputs {
            match output {
                Output::Stdout(_) => writers.push(Box::new(io::stdout())),
                Output::File(sink) => {
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&sink.file)
                        .with_context(|| format!("opening event sink {}", sink.file.display()))?;
                    writers.push(Box::new(file));
                }
            }
        }
        if writers.is_empty() {
            bail!("policy has no output sinks");
        }
        Ok(Self { writers, format })
    }

    #[tracing::instrument(level = "trace", skip_all, fields(kind = ?event.kind, rule = event.rule.as_deref()))]
    pub fn write(&mut self, event: &Event) -> Result<()> {
        let mut line = match self.format {
            EventFormat::Oxmoat => serde_json::to_vec(event).context("serializing event")?,
            EventFormat::Tetragon => serde_json::to_vec(&tetragon::render(event, &event.host))
                .context("serializing event")?,
        };
        line.push(b'\n');
        for writer in &mut self.writers {
            writer.write_all(&line).context("writing event")?;
            writer.flush().context("flushing event")?;
        }
        Ok(())
    }
}
