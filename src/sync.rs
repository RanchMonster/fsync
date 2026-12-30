mod fs_path;
mod fs_watcher;
mod peer_stream;

use std::collections::hash_map::Keys;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use quinn::{Connection, Side, StoppedError, VarInt};
use quinn::{ReadError, ReadExactError, ReadToEndError, RecvStream};
use quinn::{SendStream, WriteError};

use tokio::sync::Mutex;
use tokio::task;
use tokio::time::timeout;

use blake3::Hash;
use fs_path::FsyncSafePath;
use postcard::experimental::max_size::MaxSize;
use rustls::Connection::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::instrument;
use x509_parser::nom::Err;

use crate::sync::fs_path::MAX_NAME_LENGTH;
use crate::sync::peer_stream::StreamError;

const MAX_FSYNC_PACKET_SIZE: usize = 4096;
#[derive(Debug, Error)]
pub enum Error {
   #[error(transparent)]
   Io(#[from] std::io::Error),
   #[error(transparent)]
   Notify(#[from] notify::Error),
   #[error(transparent)]
   Ignore(#[from] ignore::Error),
   #[error("Peer connection was lost: {0}")]
   PeerConnectionLost(String),
   #[error("{0}")]
   StreamError(String),
   #[error("Failed to encode or decode data packet")]
   PostCard(#[from] postcard::Error),
}
impl From<WriteError> for Error {
   fn from(value: WriteError) -> Self {
      use Error::{PeerConnectionLost, StreamError};

      match value {
         WriteError::Stopped(var_int) => {
            StreamError(format!("Stream closed unexpectedly with code:{var_int}"))
         }
         WriteError::ConnectionLost(connection_error) => {
            PeerConnectionLost(connection_error.to_string())
         }
         WriteError::ClosedStream => StreamError("Stream closed unexpectedly".to_string()),
         WriteError::ZeroRttRejected => todo!(
            "I have to find how I want to handle this and if this would even happen since I never use into_0rtt"
         ),
      }
   }
}
impl From<ReadError> for Error {
   fn from(value: ReadError) -> Self {
      use Error::{PeerConnectionLost, StreamError};
      match value {
         ReadError::Reset(var_int) => {
            StreamError(format!("Stream closed unexpectedly with code:{var_int}"))
         }
         ReadError::ConnectionLost(connection_error) => {
            PeerConnectionLost(connection_error.to_string())
         }
         ReadError::ClosedStream => StreamError("Stream closed unexpectedly".to_string()),
         ReadError::IllegalOrderedRead => todo!(),
         ReadError::ZeroRttRejected => todo!(),
      }
   }
}
impl From<StoppedError> for Error {
   fn from(value: StoppedError) -> Self {
      match value {
         StoppedError::ConnectionLost(connection_error) => todo!(),
         StoppedError::ZeroRttRejected => todo!(),
      }
   }
}

type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Serialize, Deserialize)]
enum Event {
   Insert {
      target: FsyncSafePath,
      position: usize,
      size: usize,
   },
   Delete {
      target: FsyncSafePath,
      start: usize,
      end: usize,
   },
   Rename {
      from: FsyncSafePath,
      to: FsyncSafePath,
   },
   Remove(FsyncSafePath),
}
#[derive(Debug, Serialize, Deserialize)]
struct SyncEvent {
   tree: String,
   changes: Event,
   timestamp: SystemTime,
   hash: Hash,
}

struct PeerEventStream {
   tx: SendStream,
   rx: RecvStream,
   buffer: Vec<u8>,
   tree_name: String,
}

impl PeerEventStream {
   fn new(tx: SendStream, rx: RecvStream, tree_name: String) -> Self {
      Self {
         tree_name,
         tx,
         rx,
         buffer: Vec::with_capacity(MAX_FSYNC_PACKET_SIZE),
      }
   }
}

type StreamId = u64;

type StreamHandler = dyn FnOnce(RecvStream, SendStream) -> Box<dyn Future<Output = Result<()>>>;

#[derive(Debug, Serialize, Deserialize)]
enum Action {
   ReadFileStreamRequest { tree: String, target: FsyncSafePath },
   WriteFileStreamRequest { tree: String, target: FsyncSafePath },
   FileHashStreamRequest { tree: String, target: FsyncSafePath },
   ListTrees,
   SubscribeToTree { tree: String },
   // Add more actions as needed
}
#[derive(Debug, Serialize, Deserialize)]
struct Packet {
   stream_callback_id: StreamId,
   action: Action,
}

struct PacketBuffer {
   bytes: Vec<u8>,
   len: usize,
}

impl PacketBuffer {
   fn new(capacity: usize) -> Self {
      Self {
         bytes: vec![0; capacity],
         len: 0,
      }
   }

   fn writable(&mut self) -> &mut [u8] {
      &mut self.bytes[self.len..]
   }

   fn commit_read(&mut self, read: usize) {
      self.len += read;
   }

   fn has_pending_data(&self) -> bool {
      self.len != 0
   }

   fn is_full(&self) -> bool {
      self.len == self.bytes.len()
   }

   fn next_packet(&mut self) -> Result<Option<Packet>> {
      let (packet, consumed) = match postcard::take_from_bytes::<Packet>(&self.bytes[..self.len]) {
         Ok((packet, remainder)) => (packet, self.len - remainder.len()),
         Err(postcard::Error::DeserializeUnexpectedEnd) => return Ok(None),
         Err(error) => return Err(error.into()),
      };

      self.bytes.copy_within(consumed..self.len, 0);
      self.len -= consumed;
      Ok(Some(packet))
   }

   fn drain_packets(&mut self) -> Result<Vec<Packet>> {
      let mut packets = Vec::new();
      while let Some(packet) = self.next_packet()? {
         packets.push(packet);
      }
      Ok(packets)
   }
}

fn handle_read_result(
   result: std::result::Result<Option<usize>, ReadError>, has_pending_data: bool,
) -> Result<Option<usize>> {
   match result {
      Ok(Some(read)) => Ok(Some(read)),
      Ok(None) if has_pending_data => Err(Error::StreamError(
         "Stream closed with an incomplete packet".to_string(),
      )),
      Ok(None) => Ok(None),
      Err(error) => Err(error.into()),
   }
}
#[instrument(skip(peer), err)]
async fn open_and_route_stream(peer: Connection, packet: Packet) -> Result<()> {
   use Error::StreamError;
   let Packet {
      action,
      stream_callback_id,
   } = packet;
   let (mut tx, mut rx) = peer
      .open_bi()
      .await
      .map_err(|error| StreamError(format!("Failed to open stream: {error}")))?;

   match action {
      Action::ReadFileStreamRequest { tree, target } => todo!(),
      Action::WriteFileStreamRequest { tree, target } => todo!(),
      Action::FileHashStreamRequest { tree, target } => todo!(),
      Action::ListTrees => todo!(),
      Action::SubscribeToTree { tree } => todo!(),
   }

   todo!()
}

pub async fn start_syncing_with_peer(
   peer: Connection, local_trees: &'static HashMap<String, PathBuf>,
) -> Result<()> {
   use Action::ListTrees;
   use Error::PeerConnectionLost;
   use Ordering::Release;
   use Side::{Client, Server};

   let (mut tx, mut rx) = match peer.side() {
      Client => peer.accept_bi().await,
      Server => peer.open_bi().await,
   }
   .map_err(|error| PeerConnectionLost(error.to_string()))?;

   let mut packet_buffer = PacketBuffer::new(MAX_FSYNC_PACKET_SIZE);
   loop {
      tokio::select! {
         read = rx.read(packet_buffer.writable()) => {
            let Some(read) = handle_read_result(read, packet_buffer.has_pending_data())? else {
               break;
            };
            packet_buffer.commit_read(read);

            for packet in packet_buffer.drain_packets()? {
                task::spawn(open_and_route_stream(peer.clone(), packet));
            }

            if packet_buffer.is_full() {
               return Err(Error::StreamError(
                  "Packet exceeds the maximum buffer size".to_string(),
               ));
            }
         }
         // Add other select branches here.
      }
   }

   Ok(())
}
