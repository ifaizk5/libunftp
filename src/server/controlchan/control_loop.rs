use crate::server::switchboard::SocketAddrPair;
use crate::{
    auth::{AuthenticationPipeline, UserDetail},
    metrics::MetricsMiddleware,
    notification::{DataListener, PresenceListener},
    options::ActivePassiveMode,
    server::{
        Event, Session, SessionState,
        chancomms::{ControlChanMsg, SwitchboardMessage, SwitchboardSender},
        controlchan::{
            Reply, ReplyCode,
            active_passive::ActivePassiveEnforcerMiddleware,
            auth::AuthMiddleware,
            codecs::FtpCodec,
            command::Command,
            commands::{self, AuthParam},
            error::ControlChanError,
            error::ControlChanErrorKind,
            ftps::{FtpsControlChanEnforcerMiddleware, FtpsDataChanEnforcerMiddleware},
            handler::{CommandContext, CommandHandler},
            log::LoggingMiddleware,
            middleware::ControlChanMiddleware,
            notify::EventDispatcherMiddleware,
        },
        failed_logins::FailedLoginsCache,
        ftpserver::options::{FtpsRequired, FtpsSessionReuse, PassiveHost, SharedBinder, SiteCommandHandler, SiteMd5},
        session::{ControlChannelTls, SharedSession},
        shutdown,
        tls::FtpsConfig,
    },
    storage::{ErrorKind, Metadata, StorageBackend},
};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use futures_util::{SinkExt, StreamExt};
use rustls::ServerConnection;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    ops::RangeInclusive,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::{
        Mutex,
        mpsc::{Receiver, Sender, channel},
    },
    task::JoinHandle,
};
use tokio_util::codec::{Decoder, Framed};

/// Maximum TLS ciphertext record payload size (RFC 5246 §6.2.3 / RFC 8446 §5.2: 2^14 + 2048).
const MAX_TLS_RECORD_PAYLOAD: usize = 16384 + 2048;

/// Maximum number of TLS records consumed while waiting for the peer's `close_notify` alert after
/// `CCC` before treating the stream as malformed.
const MAX_SHUTDOWN_TLS_RECORDS: usize = 16;

/// How long to wait after sending the `200` reply to `CCC` for an active client (such as `lftp`
/// or `curl --ftp-ssl-ccc-mode active`) to send its TLS `close_notify` first before the server
/// sends its own `close_notify`.
///
/// Waiting briefly serves two purposes:
/// - Active clients initiate shutdown immediately upon receiving `200`, so the server responds
///   with `close_notify` right away without coalescing it into the same TCP segment as the `200`
///   reply (which triggers a known `lftp` bug where `ReceiveResp` treats an immediately following
///   TLS EOF as "Peer closed connection" before switching to `WAITING_CCC_SHUTDOWN`).
/// - Passive clients (such as `curl --ftp-ssl-ccc` in its default passive mode) do not send a
///   client `close_notify` and wait for the server's `close_notify`; once this short window
///   elapses, the server sends its `close_notify` and finishes the downgrade.
const CCC_CLIENT_CLOSE_NOTIFY_WAIT: Duration = Duration::from_millis(50);

struct PlainStream {
    io: TcpStream,
    read_buf: BytesMut,
}

impl PlainStream {
    fn new(io: TcpStream) -> Self {
        Self { io, read_buf: BytesMut::new() }
    }

    fn prepend_read_buf(&mut self, mut bytes: BytesMut) {
        if bytes.is_empty() {
            return;
        }
        if self.read_buf.is_empty() {
            self.read_buf = bytes;
        } else {
            bytes.extend_from_slice(&self.read_buf);
            self.read_buf = bytes;
        }
    }
}

impl AsyncRead for PlainStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf[..n]);
            self.read_buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for PlainStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

enum DowngradeReadState {
    InspectNext,
    ReadingHeader { header: [u8; 5], filled: usize },
    ReadingRecord { record: Vec<u8>, filled: usize },
    Plaintext,
}

/// Control stream wrapper used right after `CCC` once the server has sent `200` and its TLS
/// `close_notify` alert.
///
/// Clients differ in how they finish `CCC` TLS shutdown:
/// - Active shutdown (`lftp`, `curl --ftp-ssl-ccc-mode active`, RFC 4217 §12.3): the client sends
///   its own TLS `close_notify` alert and then plaintext FTP commands (possibly pipelined together).
/// - Passive shutdown (`curl --ftp-ssl-ccc` default): the client waits for the server's
///   `close_notify` and switches straight to plaintext without sending its own `close_notify`.
///
/// This stream inspects the next incoming byte: if it starts a TLS record (content types 20..=23,
/// which never begin an ASCII FTP command), it reads exactly that TLS record by its 5-byte length
/// header and feeds it to `rustls` until `close_notify` is received, leaving any immediately
/// following plaintext FTP command bytes untouched in `plain`. Otherwise it switches immediately
/// to plaintext and delivers that byte to `FtpCodec`.
struct DowngradingStream {
    plain: PlainStream,
    conn: Option<ServerConnection>,
    state: DowngradeReadState,
    records_consumed: usize,
}

impl DowngradingStream {
    fn new(plain: PlainStream, conn: ServerConnection) -> Self {
        Self {
            plain,
            conn: Some(conn),
            state: DowngradeReadState::InspectNext,
            records_consumed: 0,
        }
    }

    /// Drives the TLS-shutdown read state machine until either:
    /// - the peer's `close_notify` has been consumed (`Ok(PeerShutdown::TlsClosed)`),
    /// - the peer closed the TCP connection cleanly (`Ok(PeerShutdown::Eof)`), or
    /// - a non-TLS plaintext byte arrived (`Ok(PeerShutdown::Plaintext)`), which is preserved in
    ///   `self.plain.read_buf` for `FtpCodec`.
    async fn wait_for_peer_shutdown(&mut self) -> io::Result<PeerShutdown> {
        std::future::poll_fn(|cx| self.poll_shutdown_step(cx)).await
    }

    fn poll_shutdown_step(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<PeerShutdown>> {
        loop {
            match &mut self.state {
                DowngradeReadState::Plaintext => {
                    return Poll::Ready(Ok(PeerShutdown::TlsClosed));
                }
                DowngradeReadState::InspectNext => {
                    let mut byte = [0u8; 1];
                    let mut one = ReadBuf::new(&mut byte);
                    match Pin::new(&mut self.plain).poll_read(cx, &mut one) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            if one.filled().is_empty() {
                                self.conn = None;
                                self.state = DowngradeReadState::Plaintext;
                                return Poll::Ready(Ok(PeerShutdown::Eof));
                            }
                            let first = byte[0];
                            // TLS record content types: ChangeCipherSpec(20), Alert(21),
                            // Handshake(22), ApplicationData(23).
                            if (20..=23).contains(&first) {
                                let mut header = [0u8; 5];
                                header[0] = first;
                                self.state = DowngradeReadState::ReadingHeader { header, filled: 1 };
                            } else {
                                self.conn = None;
                                self.state = DowngradeReadState::Plaintext;
                                self.plain.prepend_read_buf(BytesMut::from(&[first][..]));
                                return Poll::Ready(Ok(PeerShutdown::Plaintext));
                            }
                        }
                    }
                }
                DowngradeReadState::ReadingHeader { header, filled } => {
                    while *filled < 5 {
                        let mut slice_buf = ReadBuf::new(&mut header[*filled..5]);
                        match Pin::new(&mut self.plain).poll_read(cx, &mut slice_buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = slice_buf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "unexpected EOF reading TLS record header during CCC shutdown",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    let version_major = header[1];
                    let version_minor = header[2];
                    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    if version_major != 0x03 || version_minor > 0x04 || payload_len > MAX_TLS_RECORD_PAYLOAD {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid TLS record header during CCC shutdown")));
                    }
                    let mut record = vec![0u8; 5 + payload_len];
                    record[..5].copy_from_slice(header);
                    self.state = DowngradeReadState::ReadingRecord { record, filled: 5 };
                }
                DowngradeReadState::ReadingRecord { record, filled } => {
                    while *filled < record.len() {
                        let mut slice_buf = ReadBuf::new(&mut record[*filled..]);
                        match Pin::new(&mut self.plain).poll_read(cx, &mut slice_buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = slice_buf.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "unexpected EOF reading TLS record payload during CCC shutdown",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }

                    let conn = self.conn.as_mut().expect("TLS connection must exist while downgrading");
                    // Feed only this single TLS record so any plaintext FTP command bytes that
                    // arrived immediately after close_notify remain untouched in `plain`.
                    let mut cursor = record.as_slice();
                    while !cursor.is_empty() {
                        match conn.read_tls(&mut cursor) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(err) => return Poll::Ready(Err(err)),
                        }
                    }
                    let io_state = match conn.process_new_packets() {
                        Ok(state) => state,
                        Err(err) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err))),
                    };
                    if io_state.plaintext_bytes_to_read() > 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected TLS application data received after CCC",
                        )));
                    }
                    if io_state.peer_has_closed() {
                        self.state = DowngradeReadState::Plaintext;
                        return Poll::Ready(Ok(PeerShutdown::TlsClosed));
                    } else {
                        self.records_consumed += 1;
                        if self.records_consumed >= MAX_SHUTDOWN_TLS_RECORDS {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "too many TLS records without close_notify during CCC shutdown",
                            )));
                        }
                        self.state = DowngradeReadState::InspectNext;
                    }
                }
            }
        }
    }

    async fn send_server_close_notify(&mut self) -> io::Result<()> {
        if let Some(conn) = self.conn.as_mut() {
            conn.send_close_notify();
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out)?;
                self.plain.write_all(&out).await?;
            }
            self.plain.flush().await?;
        }
        Ok(())
    }
}

enum PeerShutdown {
    TlsClosed,
    Plaintext,
    Eof,
}

impl AsyncRead for DowngradingStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !matches!(this.state, DowngradeReadState::Plaintext) {
            match this.poll_shutdown_step(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(PeerShutdown::Eof)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(PeerShutdown::TlsClosed | PeerShutdown::Plaintext)) => {
                    this.conn = None;
                }
            }
        }

        Pin::new(&mut this.plain).poll_read(cx, buf)
    }
}

impl AsyncWrite for DowngradingStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.plain).poll_write(cx, buf)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.plain).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.plain.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.plain).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.plain).poll_shutdown(cx)
    }
}

enum ControlStream {
    Plain(PlainStream),
    Tls(Box<tokio_rustls::server::TlsStream<PlainStream>>),
    Downgrading(Box<DowngradingStream>),
}

impl AsyncRead for ControlStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ControlStream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            ControlStream::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            ControlStream::Downgrading(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ControlStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match &mut *self {
            ControlStream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            ControlStream::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            ControlStream::Downgrading(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        match &mut *self {
            ControlStream::Plain(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            ControlStream::Tls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            ControlStream::Downgrading(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            ControlStream::Plain(stream) => stream.is_write_vectored(),
            ControlStream::Tls(stream) => stream.is_write_vectored(),
            ControlStream::Downgrading(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ControlStream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            ControlStream::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            ControlStream::Downgrading(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ControlStream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            ControlStream::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            ControlStream::Downgrading(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

type ControlChannel = Framed<ControlStream, FtpCodec>;

enum ControlChannelTransition {
    None,
    UpgradeToTls,
    DowngradeToPlaintext,
}

/// Runs the server side of the TLS handshake on the control connection after the 234 reply to
/// `AUTH TLS`. Returns the secured connection and the client's certificate chain, if it sent one.
///
/// Bytes the client sent after the `AUTH TLS` line that the codec has already read (the start of
/// the handshake, sent together with the command) are handed to the TLS acceptor, not dropped.
async fn accept_tls(channel: ControlChannel, ftps_config: &FtpsConfig) -> io::Result<(ControlStream, Option<Vec<unftp_core::auth::ClientCert>>)> {
    let acceptor: tokio_rustls::TlsAcceptor = match ftps_config {
        FtpsConfig::On { tls_config } => tls_config.clone().into(),
        _ => panic!("Could not create TLS acceptor. Illegal program state"),
    };
    let parts = channel.into_parts();
    let mut plain = match parts.io {
        ControlStream::Plain(plain) => plain,
        ControlStream::Tls(_) | ControlStream::Downgrading(_) => {
            return Err(io::Error::other("control channel is already using or leaving TLS"));
        }
    };
    plain.prepend_read_buf(parts.read_buf);
    let stream = acceptor.accept(plain).await?;
    let connection: &ServerConnection = stream.get_ref().1;
    let cert_chain = connection
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| unftp_core::auth::ClientCert(c.as_ref().to_vec())).collect());
    Ok((ControlStream::Tls(Box::new(stream)), cert_chain))
}

/// Shuts down TLS on the control connection after the 200 reply to `CCC` has been flushed,
/// leaving the underlying TCP socket open for plaintext FTP commands (RFC 4217 §5).
async fn downgrade_tls(channel: ControlChannel) -> io::Result<ControlStream> {
    let parts = channel.into_parts();
    if !parts.read_buf.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected buffered TLS data after CCC command"));
    }
    let tls_stream = match parts.io {
        ControlStream::Tls(stream) => stream,
        ControlStream::Plain(_) | ControlStream::Downgrading(_) => {
            return Err(io::Error::other("cannot downgrade plaintext control channel"));
        }
    };
    let (plain, mut conn) = tls_stream.into_inner();
    let io_state = conn.process_new_packets().map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if io_state.plaintext_bytes_to_read() > 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected buffered TLS plaintext after CCC command",
        ));
    }

    let mut downgrading = DowngradingStream::new(plain, conn);
    if io_state.peer_has_closed() {
        downgrading.send_server_close_notify().await?;
        return Ok(ControlStream::Plain(downgrading.plain));
    }

    match tokio::time::timeout(CCC_CLIENT_CLOSE_NOTIFY_WAIT, downgrading.wait_for_peer_shutdown()).await {
        Ok(Ok(PeerShutdown::TlsClosed)) => {
            downgrading.send_server_close_notify().await?;
            Ok(ControlStream::Plain(downgrading.plain))
        }
        Ok(Ok(PeerShutdown::Plaintext | PeerShutdown::Eof)) => Ok(ControlStream::Plain(downgrading.plain)),
        Ok(Err(err)) => Err(err),
        Err(_) => {
            // Peer did not initiate TLS shutdown first (e.g. passive CCC mode or server-first
            // shutdown): send our close_notify now without shutting down the TCP socket, and let
            // DowngradingStream consume any client close_notify that follows.
            downgrading.send_server_close_notify().await?;
            Ok(ControlStream::Downgrading(Box::new(downgrading)))
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config<Storage, User>
where
    Storage: StorageBackend<User>,
    User: UserDetail,
{
    pub storage: Storage,
    pub greeting: &'static str,
    pub help_text: Option<Arc<[String]>>,
    pub auth_pipeline: Arc<AuthenticationPipeline<User>>,
    pub passive_ports: RangeInclusive<u16>,
    pub passive_host: PassiveHost,
    pub ftps_config: FtpsConfig,
    pub collect_metrics: bool,
    pub idle_session_timeout: Duration,
    pub logger: slog::Logger,
    pub ftps_required_control_chan: FtpsRequired,
    pub ftps_required_data_chan: FtpsRequired,
    pub ftps_session_reuse: FtpsSessionReuse,
    pub site_md5: SiteMd5,
    pub site_handlers: Arc<HashMap<String, Arc<dyn SiteCommandHandler<Storage, User>>>>,
    pub data_listener: Arc<dyn DataListener>,
    pub presence_listener: Arc<dyn PresenceListener>,
    pub active_passive_mode: ActivePassiveMode,
    pub binder: Option<SharedBinder>,
}

/// Does TCP processing when an FTP client connects
#[tracing_attributes::instrument]
pub(crate) async fn spawn<Storage, User>(
    config: Config<Storage, User>,
    tcp_stream: TcpStream,
    control_connection: Option<SocketAddrPair>,
    switchboard_msg_tx: Option<SwitchboardSender<Storage, User>>,
    mut shutdown: shutdown::Listener,
    failed_logins: Option<Arc<FailedLoginsCache>>,
) -> Result<JoinHandle<()>, ControlChanError>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    let Config {
        storage,
        auth_pipeline,
        passive_ports,
        passive_host,
        ftps_config,
        ftps_required_control_chan,
        ftps_required_data_chan,
        ftps_session_reuse,
        collect_metrics,
        idle_session_timeout,
        logger,
        site_md5: sitemd5,
        site_handlers,
        help_text,
        data_listener,
        presence_listener,
        active_passive_mode,
        binder,
        ..
    } = config;

    // Give this control connection its own isolated TLS resumption state so that its data
    // connections can only ever resume a TLS session established on this control connection.
    let ftps_config = ftps_config.for_control_connection();
    let tls_configured = matches!(ftps_config, FtpsConfig::On { .. });
    let storage_features = storage.supported_features();
    let (control_msg_tx, mut control_msg_rx): (Sender<ControlChanMsg>, Receiver<ControlChanMsg>) = channel(1);
    let local_addr = tcp_stream.local_addr()?;
    let mut session: Session<Storage, User> = Session::new(Arc::new(storage), tcp_stream.peer_addr()?)
        .ftps(ftps_config.clone())
        .ftps_session_reuse(ftps_session_reuse)
        .metrics(collect_metrics)
        .control_msg_tx(control_msg_tx.clone())
        .control_connection(control_connection)
        .failed_logins(failed_logins);
    if let Some(b) = binder {
        session = session.binder(b);
    }

    let mut logger = logger.new(slog::o!("trace-id" => format!("{}", session.trace_id), "source" => format!("{}", session.client_addr())));

    let shared_session: SharedSession<Storage, User> = Arc::new(Mutex::new(session));

    let event_chain = PrimaryEventHandler {
        logger: logger.clone(),
        session: shared_session.clone(),
        auth_pipeline: auth_pipeline.clone(),
        tls_configured,
        passive_ports,
        passive_host,
        tx_control_chan: control_msg_tx,
        local_addr,
        storage_features,
        tx_proxy_loop: switchboard_msg_tx.clone(),
        sitemd5,
        site_handlers,
        help_text,
        active_passive_mode,
    };

    let event_chain = EventDispatcherMiddleware::new(data_listener, presence_listener, event_chain);

    let event_chain = ActivePassiveEnforcerMiddleware {
        mode: active_passive_mode,
        next: event_chain,
    };

    let event_chain = AuthMiddleware {
        session: shared_session.clone(),
        next: event_chain,
    };

    let event_chain = FtpsControlChanEnforcerMiddleware {
        session: shared_session.clone(),
        ftps_requirement: ftps_required_control_chan,
        next: event_chain,
    };

    let event_chain = FtpsDataChanEnforcerMiddleware {
        session: shared_session.clone(),
        ftps_requirement: ftps_required_data_chan,
        next: event_chain,
    };

    let event_chain = LoggingMiddleware {
        logger: logger.clone(),
        sequence_nr: 0,
        next: event_chain,
    };

    let mut event_chain = MetricsMiddleware {
        collect_metrics,
        next: event_chain,
    };

    let codec = FtpCodec::new();
    let cmd_and_reply_stream: ControlChannel = codec.framed(ControlStream::Plain(PlainStream::new(tcp_stream)));
    let (mut reply_sink, mut command_source) = cmd_and_reply_stream.split();

    reply_sink.send(Reply::new(ReplyCode::ServiceReady, config.greeting)).await?;
    reply_sink.flush().await?;

    let jh = tokio::spawn(async move {
        // The control channel event loop
        slog::info!(logger, "Starting control loop");
        loop {
            let incoming = {
                #[allow(unused_assignments)]
                let mut incoming = None;
                let mut timeout_delay = Box::pin(tokio::time::sleep(idle_session_timeout));
                tokio::select! {
                    cmd = command_source.next() => {
                        match cmd {
                            Some(cmd_result) => incoming = Some(cmd_result.flatten().map(Event::Command)),
                            None => {
                                slog::info!(logger, "Control connection was closed.");
                                incoming = Some(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop)))
                            }
                        }
                    },
                    Some(msg) = control_msg_rx.recv() => {
                        incoming = Some(Ok(Event::InternalMsg(msg)));
                    },
                    _ = &mut timeout_delay => {
                        let session = shared_session.lock().await;
                        match session.data_busy {
                            true => incoming = None,
                            false => incoming = Some(Err(ControlChanError::new(ControlChanErrorKind::ControlChannelTimeout)))
                        };
                    },
                    _ = shutdown.listen() => {
                        slog::info!(logger, "Closing open control connection because of shutdown signal");
                        incoming = Some(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop)))
                        // TODO: Do we want to wait a bit for a data transfer to complete i.e. session.data_busy is true?
                    }
                }
                incoming
            };
            match incoming {
                None => {} // Loop again
                Some(Ok(Event::InternalMsg(ControlChanMsg::ExitControlLoop))) => {
                    let _ = event_chain.handle(Event::InternalMsg(ControlChanMsg::ExitControlLoop)).await;
                    if let Some(tx) = switchboard_msg_tx
                        && let Err(err) = tx.send(SwitchboardMessage::CloseDataPortCommand(shared_session.clone())).await
                    {
                        slog::warn!(logger, "Could not send CloseDataPortCommand to channel: {}", err);
                        return;
                    };
                    slog::debug!(logger, "Exiting control loop");
                    return;
                }
                Some(Ok(event)) => {
                    if let Event::Command(Command::User { username }) = &event {
                        let s: String = String::from_utf8_lossy(username).into();
                        logger = logger.new(slog::o!("username" => s));
                    }

                    let auth_tls = matches!(event, Event::Command(Command::Auth { protocol: AuthParam::Tls }));
                    let clear_cmd_chan = matches!(event, Event::Command(Command::Ccc));

                    let handle_result = match event_chain.handle(event).await {
                        Err(e) => Err(e),
                        Ok(reply) => {
                            let transition = if auth_tls
                                && matches!(
                                    reply,
                                    Reply::CodeAndMsg {
                                        code: ReplyCode::AuthOkayNoDataNeeded,
                                        ..
                                    }
                                ) {
                                ControlChannelTransition::UpgradeToTls
                            } else if clear_cmd_chan
                                && matches!(
                                    reply,
                                    Reply::CodeAndMsg {
                                        code: ReplyCode::CommandOkay,
                                        ..
                                    }
                                )
                            {
                                ControlChannelTransition::DowngradeToPlaintext
                            } else {
                                ControlChannelTransition::None
                            };
                            reply_sink.send(reply).await.map(|()| transition)
                        }
                    };

                    match handle_result {
                        Err(chan_err) => {
                            slog::warn!(logger, "Event handler chain error: {:?}. Closing control connection", chan_err);
                            return;
                        }
                        Ok(ControlChannelTransition::None) => {}
                        Ok(ControlChannelTransition::UpgradeToTls) => {
                            // The 234 reply to AUTH TLS is out and the client starts the TLS
                            // handshake right after reading it, so TLS starts here, before
                            // anything else is read from the plain connection.
                            slog::info!(logger, "Upgrading control channel to TLS");
                            let channel = reply_sink.reunite(command_source).expect("halves of the same control channel");
                            let (io, cert_chain) = match accept_tls(channel, &ftps_config).await {
                                Ok(accepted) => accepted,
                                Err(err) => {
                                    slog::warn!(logger, "Closing control channel. Could not upgrade to TLS: {}", err);
                                    return;
                                }
                            };
                            if cert_chain.is_some() {
                                shared_session.lock().await.cert_chain = cert_chain;
                            }
                            let (sink, src) = FtpCodec::new().framed(io).split();
                            reply_sink = sink;
                            command_source = src;

                            if let Err(chan_err) = event_chain.handle(Event::InternalMsg(ControlChanMsg::SecureControlChannel)).await {
                                slog::warn!(logger, "Event handler chain error: {:?}. Closing control connection", chan_err);
                                return;
                            }
                        }
                        Ok(ControlChannelTransition::DowngradeToPlaintext) => {
                            // The 200 reply to CCC is out over TLS; shut down the TLS layer on
                            // the socket while leaving the underlying TCP stream open in plaintext
                            // (RFC 4217 §5).
                            slog::info!(logger, "Downgrading control channel to plaintext after CCC");
                            let channel = reply_sink.reunite(command_source).expect("halves of the same control channel");
                            let io = match downgrade_tls(channel).await {
                                Ok(downgraded) => downgraded,
                                Err(err) => {
                                    slog::warn!(logger, "Closing control channel. Could not downgrade from TLS: {}", err);
                                    return;
                                }
                            };
                            let (sink, src) = FtpCodec::new().framed(io).split();
                            reply_sink = sink;
                            command_source = src;

                            if let Err(chan_err) = event_chain.handle(Event::InternalMsg(ControlChanMsg::PlaintextControlChannel)).await {
                                slog::warn!(logger, "Event handler chain error: {:?}. Closing control connection", chan_err);
                                return;
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    let (reply, close_connection) = handle_control_channel_error(logger.clone(), e);
                    let result = reply_sink.send(reply).await;
                    if result.is_err() {
                        slog::warn!(logger, "Could not send error reply to client");
                        return;
                    }
                    if close_connection {
                        return;
                    }
                }
            }
        }
    });

    Ok(jh)
}

// gets the reply to be sent to the client and tells if the connection should be closed.
fn handle_control_channel_error(logger: slog::Logger, error: ControlChanError) -> (Reply, bool) {
    slog::warn!(logger, "Control channel error: {:?}", error);
    match error.kind() {
        ControlChanErrorKind::UnknownCommand { .. } => (Reply::new(ReplyCode::CommandSyntaxError, "Command not implemented"), false),
        ControlChanErrorKind::Utf8Error => (Reply::new(ReplyCode::CommandSyntaxError, "Invalid UTF8 in command"), true),
        ControlChanErrorKind::InvalidCommand => (Reply::new(ReplyCode::ParameterSyntaxError, "Invalid Parameter"), false),
        ControlChanErrorKind::CommandLineTooLong => (Reply::new(ReplyCode::CommandSyntaxError, "Command line too long"), true),
        ControlChanErrorKind::ControlChannelTimeout => (
            Reply::new(ReplyCode::ClosingControlConnection, "Session timed out. Closing control connection"),
            true,
        ),
        _ => (Reply::new(ReplyCode::LocalError, "Unknown internal server error, please try again later"), true),
    }
}

#[derive(Debug)]
struct PrimaryEventHandler<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    logger: slog::Logger,
    session: SharedSession<Storage, User>,
    auth_pipeline: Arc<AuthenticationPipeline<User>>,
    tls_configured: bool,
    passive_ports: RangeInclusive<u16>,
    passive_host: PassiveHost,
    tx_control_chan: Sender<ControlChanMsg>,
    local_addr: SocketAddr,
    storage_features: u32,
    tx_proxy_loop: Option<SwitchboardSender<Storage, User>>,
    sitemd5: SiteMd5,
    site_handlers: Arc<HashMap<String, Arc<dyn SiteCommandHandler<Storage, User>>>>,
    help_text: Option<Arc<[String]>>,
    active_passive_mode: ActivePassiveMode,
}

impl<Storage, User> PrimaryEventHandler<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    #[tracing_attributes::instrument]
    async fn handle_internal_msg(&self, msg: ControlChanMsg) -> Result<Reply, ControlChanError> {
        use self::ControlChanMsg::*;
        use SessionState::*;

        match msg {
            NotFound => Ok(Reply::new(ReplyCode::FileError, "File not found")),
            PermissionDenied => Ok(Reply::new(ReplyCode::FileError, "Permision denied")),
            SentData { .. } => {
                let mut session = self.session.lock().await;
                session.start_pos = 0;
                Ok(Reply::new(ReplyCode::ClosingDataConnection, "Successfully sent"))
            }
            WriteFailed => Ok(Reply::new(ReplyCode::TransientFileError, "Failed to write file")),
            ConnectionReset => Ok(Reply::new(ReplyCode::ConnectionClosed, "Datachannel unexpectedly closed")),
            WrittenData { .. } => {
                let mut session = self.session.lock().await;
                session.start_pos = 0;
                Ok(Reply::new(ReplyCode::ClosingDataConnection, "File successfully written"))
            }
            DataConnectionClosedAfterStor => Ok(Reply::new(ReplyCode::FileActionOkay, "unFTP holds your data for you")),
            DirectorySuccessfullyListed => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Listed the directory")),
            DirectoryListFailure => Ok(Reply::new(ReplyCode::ClosingDataConnection, "Failed to list the directory")),
            CwdSuccess => Ok(Reply::new(ReplyCode::FileActionOkay, "Successfully changed working directory")),
            DelFileSuccess { .. } | RmDirSuccess { .. } => Ok(Reply::new(ReplyCode::FileActionOkay, "Successfully removed")),
            DelFail => Ok(Reply::new(ReplyCode::TransientFileError, "Failed to delete the file")),
            ExitControlLoop => Ok(Reply::none()),
            SecureControlChannel => {
                let mut session = self.session.lock().await;
                session.cmd_tls = ControlChannelTls::Active;
                Ok(Reply::none())
            }
            PlaintextControlChannel => {
                let mut session = self.session.lock().await;
                session.cmd_tls = ControlChannelTls::Cleared;
                Ok(Reply::none())
            }
            MkDirSuccess { path } => Ok(Reply::new_with_string(ReplyCode::DirCreated, path)),
            MkdirFail => Ok(Reply::new(ReplyCode::FileError, "Failed to create directory")),
            RenameSuccess { .. } => Ok(Reply::new(ReplyCode::FileActionOkay, "Renamed")),
            AuthSuccess { .. } => {
                let mut session = self.session.lock().await;
                session.state = WaitCmd;
                Ok(Reply::new(ReplyCode::UserLoggedIn, "User logged in, proceed"))
            }
            AuthFailed => {
                let mut session = self.session.lock().await;
                session.state = New; // According to RFC 959, a PASS command MUST precede a USER command
                Ok(Reply::new(ReplyCode::NotLoggedIn, "Authentication failed"))
            }
            StorageError(error_type) => match error_type.kind() {
                ErrorKind::ExceededStorageAllocationError => Ok(Reply::new(ReplyCode::ExceededStorageAllocation, "Exceeded storage allocation")),
                ErrorKind::FileNameNotAllowedError => Ok(Reply::new(ReplyCode::BadFileName, "File name not allowed")),
                ErrorKind::InsufficientStorageSpaceError => Ok(Reply::new(ReplyCode::OutOfSpace, "Insufficient storage space")),
                ErrorKind::LocalError => Ok(Reply::new(ReplyCode::LocalError, "Local error")),
                ErrorKind::PageTypeUnknown => Ok(Reply::new(ReplyCode::PageTypeUnknown, "Page type unknown")),
                ErrorKind::TransientFileNotAvailable => Ok(Reply::new(ReplyCode::TransientFileError, "File not found")),
                ErrorKind::PermanentFileNotAvailable => Ok(Reply::new(ReplyCode::FileError, "File not found")),
                ErrorKind::PermanentDirectoryNotAvailable => Ok(Reply::new(ReplyCode::FileError, "Directory not found")),
                ErrorKind::PermanentDirectoryNotEmpty => Ok(Reply::new(ReplyCode::FileError, "Directory not empty")),
                ErrorKind::PermissionDenied => Ok(Reply::new(ReplyCode::FileError, "Permission denied")),
                ErrorKind::CommandNotImplemented => Ok(Reply::new(ReplyCode::CommandNotImplemented, "Command not implemented")),
                ErrorKind::ConnectionClosed => Ok(Reply::new(ReplyCode::ConnectionClosed, "Connection closed")),
            },
            CommandChannelReply(reply) => Ok(reply),
        }
    }

    #[tracing_attributes::instrument]
    async fn handle_command(&self, cmd: Command) -> Result<Reply, ControlChanError> {
        let args = CommandContext {
            parsed_command: cmd.clone(),
            session: self.session.clone(),
            auth_pipeline: self.auth_pipeline.clone(),
            tls_configured: self.tls_configured,
            passive_ports: self.passive_ports.clone(),
            passive_host: self.passive_host.clone(),
            tx_control_chan: self.tx_control_chan.clone(),
            local_addr: self.local_addr,
            storage_features: self.storage_features,
            tx_prebound_loop: self.tx_proxy_loop.clone(),
            logger: self.logger.clone(),
            sitemd5: self.sitemd5,
            site_handlers: self.site_handlers.clone(),
        };

        let handler: Box<dyn CommandHandler<Storage, User>> = match cmd {
            Command::User { username } => Box::new(commands::User::new(username)),
            Command::Pass { password } => Box::new(commands::Pass::new(password)),
            Command::Syst => Box::new(commands::Syst),
            Command::Stat { path } => Box::new(commands::Stat::new(path)),
            Command::Acct { .. } => Box::new(commands::Acct),
            Command::Type => Box::new(commands::Type),
            Command::Stru { structure } => Box::new(commands::Stru::new(structure)),
            Command::Mode { mode } => Box::new(commands::Mode::new(mode)),
            Command::Help => Box::new(commands::Help::new(self.help_text.clone())),
            Command::Noop => Box::new(commands::Noop),
            Command::Pasv => Box::new(commands::Pasv::new()),
            Command::Epsv => Box::new(commands::Epsv::new()),
            Command::Port { addr } => Box::new(commands::Port::new(addr)),
            Command::Eprt { addr } => Box::new(commands::Eprt::new(addr)),
            Command::Retr { .. } => Box::new(commands::Retr),
            Command::Stor { .. } => Box::new(commands::Stor),
            Command::List { .. } => Box::new(commands::List),
            Command::Nlst { .. } => Box::new(commands::Nlst),
            Command::Feat => Box::new(commands::Feat::new(self.active_passive_mode)),
            Command::Pwd => Box::new(commands::Pwd),
            Command::Cwd { path } => Box::new(commands::Cwd::new(path)),
            Command::Cdup => Box::new(commands::Cdup),
            Command::Opts { option } => Box::new(commands::Opts::new(option)),
            Command::Dele { path } => Box::new(commands::Dele::new(path)),
            Command::Rmd { path } => Box::new(commands::Rmd::new(path)),
            Command::Quit => Box::new(commands::Quit),
            Command::Mkd { path } => Box::new(commands::Mkd::new(path)),
            Command::Allo { .. } => Box::new(commands::Allo),
            Command::Abor => Box::new(commands::Abor),
            Command::Stou => Box::new(commands::Stou),
            Command::Rnfr { file } => Box::new(commands::Rnfr::new(file)),
            Command::Rnto { file } => Box::new(commands::Rnto::new(file)),
            Command::Auth { protocol } => Box::new(commands::Auth::new(protocol)),
            Command::Pbsz {} => Box::new(commands::Pbsz),
            Command::Ccc => Box::new(commands::Ccc),
            Command::Prot { param } => Box::new(commands::Prot::new(param)),
            Command::Size { file } => Box::new(commands::Size::new(file)),
            Command::Rest { offset } => Box::new(commands::Rest::new(offset)),
            Command::Mdtm { file } => Box::new(commands::Mdtm::new(file)),
            Command::Md5 { file } => Box::new(commands::Md5::new(file)),
            Command::Mlst { path } => Box::new(commands::Mlst::new(path)),
            Command::Mlsd { .. } => Box::new(commands::Mlsd),
            Command::Appe { .. } => Box::new(commands::Appe),
            Command::Site { command, arguments } => Box::new(commands::Site::new(command, arguments)),
            Command::Other { .. } => return Ok(Reply::new(ReplyCode::CommandSyntaxError, "Command not implemented")),
        };

        handler.handle(args).await
    }
}

#[async_trait]
impl<Storage, User> ControlChanMiddleware for PrimaryEventHandler<Storage, User>
where
    User: UserDetail + 'static,
    Storage: StorageBackend<User> + 'static,
    Storage::Metadata: Metadata,
{
    async fn handle(&mut self, event: Event) -> Result<Reply, ControlChanError> {
        match event {
            Event::Command(cmd) => self.handle_command(cmd).await,
            Event::InternalMsg(msg) => self.handle_internal_msg(msg).await,
        }
    }
}
