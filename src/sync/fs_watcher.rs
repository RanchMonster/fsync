//! Filesystem watcher implementation.
//!
//! Bridges `notify` callbacks into an async router worker, filters ignored or
//! open files, reloads `.fsyncignore` rules, and broadcasts debounced batches
//! of events to subscribers.

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use notify::{Event, RecommendedWatcher, Watcher};

use std::{
   collections::{HashMap, HashSet},
   ops::{Deref, DerefMut},
   path::{Path, PathBuf},
   sync::{Arc, LazyLock, OnceLock},
   time::Duration,
};
use thiserror::Error;
use tokio::{
   sync::{Mutex, OnceCell, broadcast, mpsc},
   task::{self},
};

use crate::{asyncify, sync::Result};

/// Name of the per-directory ignore file reloaded at runtime.
const IGNORE_FILE: &str = ".fsyncignore";
/// Lazily initialized singleton instance of the watcher thread.
static WATCHER_THREAD: OnceCell<WatcherThread> = OnceCell::const_new();

/// Maximum time to accumulate events before broadcasting a batch.
const DEBOUNCE_TIMEOUT: Duration = Duration::from_millis(100);
/// Maximum number of events buffered before forcing a broadcast.
const DEBOUNCE_BUFFER_SIZE: usize = 1024;
/// Capacity of the broadcast channel used to deliver event batches.
const CHANNEL_SIZE: usize = 100;

/// Initializes the global watcher thread singleton.
///
/// Creates the `notify` watcher, spawns the router worker that batches and
/// filters events, and returns a shared reference to the initialized
/// [`WatcherThread`].
pub async fn init_watcher_thread() -> Result<&'static WatcherThread> {
   WATCHER_THREAD
      .get_or_try_init(|| async {
         let (event_tx, event_rx) = mpsc::unbounded_channel();
         let (sender, rx) = broadcast::channel(CHANNEL_SIZE);

         let watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
            if event_tx.send(event).is_err() {
               tracing::error!("Failed to send event: watcher receiver closed");
            }
         })?;

         let worker = RouterWorker {
            event_stream: event_rx,
            ignore_map: HashMap::new(),
            sender,
         };

         task::spawn(async move {
            let mut worker = worker;
            worker.handle().await;
         });

         Ok(WatcherThread {
            watcher: Mutex::new(watcher),
            rx,
            existing_watchers: Mutex::new(HashSet::new()),
            open_files: Mutex::new(HashSet::new()),
         })
      })
      .await
}

/// Worker that filters incoming filesystem events and batches them before
/// broadcasting.
struct RouterWorker {
   /// Stream of raw events (and errors) produced by the `notify` callback.
   event_stream: mpsc::UnboundedReceiver<Result<Event, notify::Error>>,
   /// Ignore rules keyed by the directory containing each ignore file.
   ignore_map: HashMap<PathBuf, Gitignore>,
   /// Channel used to broadcast debounced batches to subscribers.
   sender: broadcast::Sender<Arc<[Event]>>,
}

impl RouterWorker {
   /// Runs the router loop until the event stream closes.
   ///
   /// Flushes buffered events when the buffer exceeds
   /// [`DEBOUNCE_BUFFER_SIZE`] or when no event arrives within
   /// [`DEBOUNCE_TIMEOUT`].
   async fn handle(&mut self) {
      let mut debounce_buffer = Vec::new();
      loop {
         if debounce_buffer.len() > DEBOUNCE_BUFFER_SIZE {
            self
               .sender
               .send(std::mem::take(&mut debounce_buffer).into())
               .expect("Watcher Thread died unexpectedly");
         }
         tokio::select! {
             Some(event) = self.event_stream.recv()=> {
                 match event {
                   Ok(event) => {
                       if let Some(event) = self.handle_event(event).await {
                          debounce_buffer.push(event);
                       }
                   }
                   Err(error) => {
                       tracing::error!(error=%error,"File watcher thread encoutered an error")
                   }
               }

             }
             _ = tokio::time::sleep(DEBOUNCE_TIMEOUT) =>{
                 if !debounce_buffer.is_empty(){


                   self.sender.send(std::mem::take(&mut debounce_buffer).into()).expect("Watcher Thread died unexpectedly");
                 }
             }
         }
      }
   }

   /// Handles a single filesystem event.
   ///
   /// Reloads ignore rules for `.fsyncignore` changes, filters out ignored or
   /// open paths, and returns `None` when no paths remain.
   async fn handle_event(&mut self, mut event: Event) -> Option<Event> {
      self.handle_ignore_update(&event);

      let paths = std::mem::take(&mut event.paths);
      for path in paths {
         if self.is_open_or_ignored(&path).await {
            continue;
         }
         event.paths.push(path);
      }

      if event.paths.is_empty() {
         None
      } else {
         Some(event)
      }
   }

   /// Returns `true` if `path` is ignored by a loaded ignore file or is
   /// currently marked as open.
   async fn is_open_or_ignored(&self, path: &Path) -> bool {
      if self.is_ignored(path) {
         return true;
      }

      let Some(watcher) = WATCHER_THREAD.get() else {
         return false;
      };

      watcher.open_files.lock().await.contains(path)
   }

   /// Checks all ancestor ignore maps to determine whether `path` is ignored.
   fn is_ignored(&self, path: &Path) -> bool {
      assert!(path.is_absolute(), "Path must be absolute");

      for ancestor in path.ancestors() {
         let Some(ignore) = self.ignore_map.get(ancestor) else {
            continue;
         };

         let Ok(relative) = path.strip_prefix(ancestor) else {
            continue;
         };

         if ignore
            .matched_path_or_any_parents(relative, path.is_dir())
            .is_ignore()
         {
            return true;
         }
      }

      false
   }

   /// Reloads ignore rules when an event modifies, creates, or removes a
   /// `.fsyncignore` file.
   async fn handle_ignore_update(&mut self, event: &Event) {
      let is_update = event.kind.is_modify() || event.kind.is_create() || event.kind.is_remove();
      if !is_update {
         return;
      }

      for path in &event.paths {
         let is_ignore_file = path.file_name().and_then(|name| name.to_str()) == Some(IGNORE_FILE);
         if !is_ignore_file {
            continue;
         }

         if let Err(error) = self.reload_ignore(path).await {
            tracing::error!(error=%error, path=%path.display(), "Failed to reload ignore file");
         }
      }
   }

   /// Rebuilds the ignore rules for the directory containing `path`, or
   /// removes its rules if the ignore file no longer exists.
   async fn reload_ignore(&mut self, path: &Path) -> Result<()> {
      let parent = path
         .parent()
         .expect("Ignore file must have a parent directory");

      if !path.is_file() {
         self.ignore_map.remove(parent);
         return Ok(());
      }

      let owned_path = path.to_owned();
      let owned_parent = path.to_owned();

      let ignore = asyncify!(
         |path: PathBuf, parent: PathBuf| {
            let mut builder = GitignoreBuilder::new(parent);
            if let Some(error) = builder.add(path) {
               return Err(error.into());
            }

            builder.build()
         },
         owned_path,
         owned_parent
      )?;

      self.ignore_map.insert(parent.to_path_buf(), ignore);
      Ok(())
   }
}

/// Shared watcher handle managing subscriptions and open-file suppression.
///
/// A single instance is stored in [`WATCHER_THREAD`] and shared across the
/// application.
pub struct WatcherThread {
   /// Underlying `notify` watcher used to register recursive watches.
   watcher: Mutex<RecommendedWatcher>,
   /// Broadcast receiver used to create new subscriptions.
   rx: broadcast::Receiver<Arc<[Event]>>,
   /// Directories that are already being watched.
   existing_watchers: Mutex<HashSet<PathBuf>>,
   /// Paths currently marked as open and therefore excluded from events.
   open_files: Mutex<HashSet<PathBuf>>,
}

impl WatcherThread {
   /// Subscribes to recursive events under `path`.
   ///
   /// Registers a new notify watch if `path` is not already watched and
   /// returns a receiver for debounced event batches.
   pub async fn subscribe(&self, path: PathBuf) -> Result<WatcherReceiver> {
      use notify::RecursiveMode::Recursive;
      assert!(path.is_dir(), "Path must be a directory");
      assert!(path.is_absolute(), "Path must be absolute");

      let mut watching = self.existing_watchers.lock().await;

      if !watching.contains(&path) {
         self.watcher.lock().await.watch(&path, Recursive)?;
         watching.insert(path.clone());
      }
      let rx = self.rx.resubscribe();

      Ok(WatcherReceiver { path, rx })
   }

   /// Marks `path` as open so subsequent events for it are filtered out.
   pub async fn mark_open_file(&self, path: PathBuf) {
      self.open_files.lock().await.insert(path);
   }

   /// Marks `path` as not open so subsequent events for it are no longer filtered out
   pub async fn unmark_open_file<P: AsRef<Path>>(&self, path: P) {
      self.open_files.lock().await.remove(path.as_ref());
   }
}

/// Subscription handle that receives debounced filesystem event batches.
pub struct WatcherReceiver {
   /// Root path this subscription is associated with.
   path: PathBuf,
   /// Broadcast receiver for batches published by the router worker.
   rx: broadcast::Receiver<Arc<[Event]>>,
}

impl WatcherReceiver {
   /// Receives the next available event batch.
   ///
   /// Returns `None` once the broadcast channel is closed, while lagged
   /// receivers skip missed messages and continue waiting
   async fn next(&mut self) -> Option<Arc<[Event]>> {
      use tokio::sync::broadcast::error::RecvError::Closed;
      loop {
         match self.rx.recv().await {
            Ok(value) => return Some(value),
            Err(Closed) => return None,
            _ => continue,
         }
      }
   }
}
