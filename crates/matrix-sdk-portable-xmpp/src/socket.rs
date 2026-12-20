//! A WebSocket (RFC 7395) as two channels of text frames: one in, one out.
//! The reader channel closing means the socket closed.

use tokio::sync::mpsc;

use crate::TransportError as XmppError;

pub(crate) type Outgoing = mpsc::UnboundedSender<String>;
pub(crate) type Incoming = mpsc::UnboundedReceiver<String>;

#[cfg(not(target_family = "wasm"))]
pub(crate) async fn connect(url: &str) -> Result<(Outgoing, Incoming), XmppError> {
    use futures_util::{SinkExt as _, StreamExt as _};
    use matrix_sdk_common::executor::spawn;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest as _};

    let mut request = url.into_client_request().map_err(|e| XmppError(e.to_string()))?;
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", "xmpp".parse().expect("a static header value"));
    let (socket, _) =
        tokio_tungstenite::connect_async(request).await.map_err(|e| XmppError(e.to_string()))?;
    let (mut sink, mut stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<String>();
    spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if sink.send(Message::Text(frame.into())).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });
    spawn(async move {
        while let Some(Ok(message)) = stream.next().await {
            match message {
                Message::Text(text) => {
                    if in_tx.send(text.to_string()).is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    Ok((out_tx, in_rx))
}

#[cfg(target_family = "wasm")]
pub(crate) async fn connect(url: &str) -> Result<(Outgoing, Incoming), XmppError> {
    use matrix_sdk_common::executor::spawn;
    use wasm_bindgen::{JsCast as _, closure::Closure};
    use web_sys::{CloseEvent, ErrorEvent, MessageEvent, WebSocket};

    let socket =
        WebSocket::new_with_str(url, "xmpp").map_err(|e| XmppError(format!("websocket: {e:?}")))?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<String>();
    let (open_tx, open_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let open_tx = std::rc::Rc::new(std::cell::RefCell::new(Some(open_tx)));

    let tx = in_tx.clone();
    let on_message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
        if let Ok(text) = event.data().dyn_into::<js_sys::JsString>() {
            let _ = tx.send(String::from(text));
        }
    });
    socket.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    // A close is reported as the framing element the server would send, so
    // the reader sees one end-of-stream whichever side closed.
    let tx = in_tx.clone();
    let on_close = Closure::<dyn FnMut(CloseEvent)>::new(move |_: CloseEvent| {
        let _ = tx.send(super::CLOSE_FRAME.to_owned());
    });
    socket.set_onclose(Some(on_close.as_ref().unchecked_ref()));

    let (tx, open) = (in_tx.clone(), open_tx.clone());
    let on_error = Closure::<dyn FnMut(ErrorEvent)>::new(move |_: ErrorEvent| {
        let _ = tx.send(super::CLOSE_FRAME.to_owned());
        if let Some(open) = open.borrow_mut().take() {
            let _ = open.send(Err("websocket error".to_owned()));
        }
    });
    socket.set_onerror(Some(on_error.as_ref().unchecked_ref()));

    let open = open_tx.clone();
    let on_open = Closure::<dyn FnMut()>::new(move || {
        if let Some(open) = open.borrow_mut().take() {
            let _ = open.send(Ok(()));
        }
    });
    socket.set_onopen(Some(on_open.as_ref().unchecked_ref()));

    // The writer task owns the socket and the closures for the life of the
    // connection.
    let writer = socket.clone();
    spawn(async move {
        let _keep = (on_message, on_close, on_error, on_open);
        while let Some(frame) = out_rx.recv().await {
            if writer.send_with_str(&frame).is_err() {
                break;
            }
        }
        let _ = writer.close();
    });

    match open_rx.await {
        Ok(Ok(())) => Ok((out_tx, in_rx)),
        Ok(Err(e)) => Err(XmppError(e)),
        Err(_) => Err(XmppError("websocket closed before opening".into())),
    }
}
