//! The listener and accept thread of a TCP server session.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;

use crate::limits::ACCEPT_RETRY_MS;
use crate::types::{CoreError, ErrorCode};

use super::error_map::{io_error, io_error_as, is_interrupted};
use super::shared::{CountToken, CtlMsg, Owner, Stop, ThreadCounter, Unit, millis};

pub(crate) struct Listening {
    pub local: SocketAddr,
    /// A second handle of the listener, for the closer's `CancelIoEx`.
    pub listener: Arc<TcpListener>,
    pub stop: Arc<Stop>,
    pub handle: JoinHandle<()>,
}

/// Binds and starts the accept thread. Accepted streams go to the control thread.
pub(crate) fn start(
    owner: Owner,
    bind: SocketAddr,
    threads: &ThreadCounter,
) -> Result<Listening, CoreError> {
    let listener = TcpListener::bind(bind).map_err(|e| io_error(&format!("bind {bind}"), &e))?;
    let local = listener
        .local_addr()
        .map_err(|e| io_error(&format!("local address of listener {bind}"), &e))?;
    let second = listener.try_clone().map_err(|e| {
        io_error_as(
            ErrorCode::Io,
            &format!("duplicate listener {local} for the closer"),
            &e,
        )
    })?;
    let stop = Arc::new(Stop::default());
    let thread_stop = stop.clone();
    let name = format!("sock-accept-{}", owner.session.0);
    let handle = threads
        .spawn_socket(name, move |token| {
            run_accept(listener, local, &thread_stop, owner, token)
        })
        .map_err(|e| {
            io_error_as(
                ErrorCode::Io,
                &format!("start accept thread for {local}"),
                &e,
            )
        })?;
    Ok(Listening {
        local,
        listener: Arc::new(second),
        stop,
        handle,
    })
}

fn run_accept(
    listener: TcpListener,
    local: SocketAddr,
    stop: &Stop,
    owner: Owner,
    token: CountToken,
) {
    let done = owner.done_guard(Unit::Accept, token);
    loop {
        let accepted = listener.accept();
        // The stop flag first. Also drops the connection the closer made to wake this thread.
        if stop.is_set() {
            break;
        }
        let keep_going = match accepted {
            Ok((stream, peer)) => owner.send(CtlMsg::Accepted {
                session: owner.session,
                life: owner.life,
                stream,
                peer,
            }),
            // Interrupted without a stop request: not a failure, accept again.
            Err(e) if is_interrupted(&e) => true,
            Err(e) => {
                let error = io_error(&format!("accept on {local}"), &e);
                let sent = owner.send(CtlMsg::Notice {
                    session: owner.session,
                    life: owner.life,
                    error,
                });
                let transient = matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                );
                sent && (transient || !stop.sleep(millis(ACCEPT_RETRY_MS)))
            }
        };
        if !keep_going {
            break;
        }
    }
    drop(listener);
    drop(done);
}
