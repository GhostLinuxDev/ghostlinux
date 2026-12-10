//! An example app in Rust for GoHost: it serves a crab at / and "ok" at
//! /health. GoHost passes the loopback port to listen on in PORT, and stops
//! the app with SIGTERM, whose default action ends it, as the app keeps no
//! state to save.

use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

const CRAB: &str = r#"
        _~^~^~_
    \) /  o o  \ (/
      '_   -   _'
      / '-----' \
"#;

/// The largest request head the app reads, as it needs only the first line.
const MAX_HEAD: usize = 16 * 1024;

struct Response {
    status: &'static str,
    content_type: &'static str,
    body: String,
}

fn main() {
    // Without PORT, as when run by hand, listen on 8080 on every address.
    let addr = match env::var("PORT") {
        Ok(port) => format!("127.0.0.1:{port}"),
        Err(_) => "0.0.0.0:8080".to_string(),
    };
    let listener = match TcpListener::bind(&addr) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("listen on {addr}: {err}");
            std::process::exit(1);
        }
    };
    eprintln!("crab {} listening on {addr}", env!("CARGO_PKG_VERSION"));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                thread::spawn(move || serve(stream));
            }
            Err(err) => eprintln!("accept: {err}"),
        }
    }
}

/// serve answers one request on stream and closes it.
fn serve(mut stream: TcpStream) {
    let timeout = Some(Duration::from_secs(10));
    if stream.set_read_timeout(timeout).is_err() || stream.set_write_timeout(timeout).is_err() {
        return;
    }
    let reader = match stream.try_clone() {
        Ok(reader) => reader,
        Err(_) => return,
    };
    let request = read_request(BufReader::new(reader));
    let head_only = matches!(&request, Some((method, _)) if method == "HEAD");
    let response = match request {
        Some((method, path)) => route(&method, &path),
        None => Response {
            status: "400 Bad Request",
            content_type: "text/plain; charset=utf-8",
            body: "bad request\n".to_string(),
        },
    };
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        response.content_type,
        response.body.len()
    );
    let mut result = stream.write_all(head.as_bytes());
    if result.is_ok() && !head_only {
        result = stream.write_all(response.body.as_bytes());
    }
    if let Err(err) = result {
        eprintln!("write response: {err}");
    }
}

/// read_request reads a request's head and returns its method and path.
fn read_request<R: BufRead>(mut reader: R) -> Option<(String, String)> {
    let mut line = String::new();
    let mut read = reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let path = target.split('?').next()?.to_string();
    // Read the headers to the blank line, so the client is not reset while
    // it still sends them.
    loop {
        let mut header = String::new();
        let n = reader.read_line(&mut header).ok()?;
        read += n;
        if n == 0 || read > MAX_HEAD {
            return None;
        }
        if header == "\r\n" || header == "\n" {
            return Some((method, path));
        }
    }
}

fn route(method: &str, path: &str) -> Response {
    if method != "GET" && method != "HEAD" {
        return Response {
            status: "405 Method Not Allowed",
            content_type: "text/plain; charset=utf-8",
            body: "method not allowed\n".to_string(),
        };
    }
    match path {
        "/" => Response {
            status: "200 OK",
            content_type: "text/html; charset=utf-8",
            body: home(),
        },
        "/health" => Response {
            status: "200 OK",
            content_type: "text/plain; charset=utf-8",
            body: "ok\n".to_string(),
        },
        _ => Response {
            status: "404 Not Found",
            content_type: "text/plain; charset=utf-8",
            body: "not found\n".to_string(),
        },
    }
}

fn home() -> String {
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Crab</title></head>\n\
         <body><pre>{CRAB}</pre>\n<p>Hello from Rust on GoHost, crab {}.</p></body></html>\n",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_serves_the_crab() {
        let response = route("GET", "/");
        assert_eq!(response.status, "200 OK");
        assert!(response.body.contains("o o"));
    }

    #[test]
    fn health_is_ok() {
        let response = route("GET", "/health");
        assert_eq!(response.status, "200 OK");
        assert_eq!(response.body, "ok\n");
    }

    #[test]
    fn unknown_path_is_not_found() {
        assert_eq!(route("GET", "/nothing").status, "404 Not Found");
        assert_eq!(route("POST", "/").status, "405 Method Not Allowed");
    }

    #[test]
    fn reads_the_request_line() {
        let request = "GET /health?x=1 HTTP/1.1\r\nHost: example\r\n\r\n";
        let got = read_request(request.as_bytes());
        assert_eq!(got, Some(("GET".to_string(), "/health".to_string())));
    }

    #[test]
    fn refuses_a_truncated_request() {
        assert_eq!(read_request("GET / HTTP/1.1\r\nHost: x\r\n".as_bytes()), None);
        assert_eq!(read_request("GARBAGE\r\n\r\n".as_bytes()), None);
    }
}
