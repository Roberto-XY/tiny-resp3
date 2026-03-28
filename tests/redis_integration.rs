use testcontainers::GenericImage;
use testcontainers::runners::AsyncRunner;
use tiny_resp3::{AggregateIter, Value, encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn start_redis() -> (testcontainers::ContainerAsync<GenericImage>, u16) {
    let node = GenericImage::new("redis", "7-alpine")
        .with_exposed_port(6379.into())
        .start()
        .await
        .unwrap();
    let port = node.get_host_port_ipv4(6379).await.unwrap();
    (node, port)
}

#[tokio::test]
async fn test_redis_resp3_negotiation() {
    let (_node, port) = start_redis().await;
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .unwrap();

    // 1. Send HELLO 3 to switch to RESP3
    let mut buf = Vec::new();
    struct VecWrite<'a>(&'a mut Vec<u8>);
    impl tiny_resp3::Write for VecWrite<'_> {
        type Error = std::io::Error;
        fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
            self.0.extend_from_slice(buf);
            Ok(())
        }
    }

    encode(&Value::Array { tail: b"", len: 2 }, &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"HELLO"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"3"), &mut VecWrite(&mut buf)).unwrap();

    stream.write_all(&buf).await.unwrap();

    // Read response
    let mut read_buf = [0u8; 1024];
    let n = stream.read(&mut read_buf).await.unwrap();
    let (response, _consumed) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();

    // Redis HELLO 3 returns a Map in RESP3
    match response {
        Value::Map { len, tail } => {
            assert!(len > 0);
            let mut iter = AggregateIter::new(tail, 2 * len);
            let first_key = iter.next().unwrap().expect("first key");
            // HELLO 3 map usually starts with "server" or "version"
            match first_key {
                Value::SimpleString(s) | Value::BulkString(s) => {
                    assert!(s == b"server" || s == b"version" || s == b"proto");
                }
                _ => panic!("Expected string key, got {:?}", first_key),
            }
        }
        Value::SimpleError(e) => {
            panic!("HELLO 3 failed with error: {}", String::from_utf8_lossy(e));
        }
        _ => panic!("Expected RESP3 Map from HELLO 3, got {:?}", response),
    }
}

#[tokio::test]
async fn test_redis_set_get() {
    let (_node, port) = start_redis().await;
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .unwrap();

    // Switch to RESP3
    stream
        .write_all(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")
        .await
        .unwrap();
    let mut read_buf = [0u8; 4096];
    let n = stream.read(&mut read_buf).await.unwrap();
    let (hello_res, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();
    assert!(
        matches!(hello_res, Value::Map { .. }),
        "Failed to switch to RESP3: {:?}",
        hello_res
    );

    // 2. SET key value
    let mut buf = Vec::new();
    struct VecWrite<'a>(&'a mut Vec<u8>);
    impl tiny_resp3::Write for VecWrite<'_> {
        type Error = std::io::Error;
        fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
            self.0.extend_from_slice(buf);
            Ok(())
        }
    }

    encode(&Value::Array { tail: b"", len: 3 }, &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"SET"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"mykey"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"myvalue"), &mut VecWrite(&mut buf)).unwrap();

    stream.write_all(&buf).await.unwrap();

    let n = stream.read(&mut read_buf).await.unwrap();
    let (response, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();
    // SET returns SimpleString("OK")
    assert_eq!(response, Value::SimpleString(b"OK"));

    // 3. GET key
    buf.clear();
    encode(&Value::Array { tail: b"", len: 2 }, &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"GET"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"mykey"), &mut VecWrite(&mut buf)).unwrap();

    stream.write_all(&buf).await.unwrap();

    let n = stream.read(&mut read_buf).await.unwrap();
    let (response, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();
    // GET returns BulkString("myvalue")
    assert_eq!(response, Value::BulkString(b"myvalue"));
}

#[tokio::test]
async fn test_redis_hset_hgetall() {
    let (_node, port) = start_redis().await;
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .unwrap();

    // Switch to RESP3
    stream
        .write_all(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")
        .await
        .unwrap();
    let mut read_buf = [0u8; 4096];
    let n = stream.read(&mut read_buf).await.unwrap();
    let (hello_res, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();
    assert!(
        matches!(hello_res, Value::Map { .. }),
        "Failed to switch to RESP3: {:?}",
        hello_res
    );

    // HSET myhash field1 value1 field2 value2
    let mut buf = Vec::new();
    struct VecWrite<'a>(&'a mut Vec<u8>);
    impl tiny_resp3::Write for VecWrite<'_> {
        type Error = std::io::Error;
        fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
            self.0.extend_from_slice(buf);
            Ok(())
        }
    }

    encode(&Value::Array { tail: b"", len: 6 }, &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"HSET"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"myhash"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"f1"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"v1"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"f2"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"v2"), &mut VecWrite(&mut buf)).unwrap();

    stream.write_all(&buf).await.unwrap();
    let _ = stream.read(&mut read_buf).await.unwrap();

    // HGETALL myhash -> should return a Map in RESP3
    buf.clear();
    encode(&Value::Array { tail: b"", len: 2 }, &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"HGETALL"), &mut VecWrite(&mut buf)).unwrap();
    encode(&Value::BulkString(b"myhash"), &mut VecWrite(&mut buf)).unwrap();

    stream.write_all(&buf).await.unwrap();

    let n = stream.read(&mut read_buf).await.unwrap();
    let (response, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();

    match response {
        Value::Map { len, tail } => {
            assert_eq!(len, 2);
            let mut iter = AggregateIter::new(tail, 2 * len);
            assert_eq!(iter.next().unwrap().unwrap(), Value::BulkString(b"f1"));
            assert_eq!(iter.next().unwrap().unwrap(), Value::BulkString(b"v1"));
            assert_eq!(iter.next().unwrap().unwrap(), Value::BulkString(b"f2"));
            assert_eq!(iter.next().unwrap().unwrap(), Value::BulkString(b"v2"));
        }
        _ => panic!("Expected Map from HGETALL, got {:?}", response),
    }
}

#[tokio::test]
async fn test_redis_set_type() {
    let (_node, port) = start_redis().await;
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .unwrap();

    // Switch to RESP3
    stream
        .write_all(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")
        .await
        .unwrap();
    let mut read_buf = [0u8; 4096];
    let _ = stream.read(&mut read_buf).await.unwrap();

    // SADD myset val1 val2
    stream
        .write_all(b"*4\r\n$4\r\nSADD\r\n$5\r\nmyset\r\n$4\r\nval1\r\n$4\r\nval2\r\n")
        .await
        .unwrap();
    let _ = stream.read(&mut read_buf).await.unwrap();

    // SMEMBERS myset -> should return a Set in RESP3
    stream
        .write_all(b"*2\r\n$8\r\nSMEMBERS\r\n$5\r\nmyset\r\n")
        .await
        .unwrap();
    let n = stream.read(&mut read_buf).await.unwrap();
    let (response, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();

    match response {
        Value::Set { len, tail } => {
            assert_eq!(len, 2);
            let mut iter = AggregateIter::new(tail, len);
            let mut members = Vec::new();
            members.push(iter.next().unwrap().unwrap());
            members.push(iter.next().unwrap().unwrap());
            assert!(members.contains(&Value::BulkString(b"val1")));
            assert!(members.contains(&Value::BulkString(b"val2")));
        }
        _ => panic!("Expected Set from SMEMBERS, got {:?}", response),
    }
}

#[tokio::test]
async fn test_redis_push_type() {
    let (_node, port) = start_redis().await;
    let mut stream = TcpStream::connect(format!("127.0.0.1:{}", port))
        .await
        .unwrap();

    // Switch to RESP3
    stream
        .write_all(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")
        .await
        .unwrap();
    let mut read_buf = [0u8; 4096];
    let _ = stream.read(&mut read_buf).await.unwrap();

    // SUBSCRIBE mychannel -> returns a Push message in RESP3
    stream
        .write_all(b"*2\r\n$9\r\nSUBSCRIBE\r\n$9\r\nmychannel\r\n")
        .await
        .unwrap();
    let n = stream.read(&mut read_buf).await.unwrap();
    let (response, _) = Value::decode(&read_buf[..n]).unwrap().complete().unwrap();

    match response {
        Value::Push { len, tail } => {
            assert!(len >= 3);
            let mut iter = AggregateIter::new(tail, len);
            assert_eq!(
                iter.next().unwrap().unwrap(),
                Value::BulkString(b"subscribe")
            );
            assert_eq!(
                iter.next().unwrap().unwrap(),
                Value::BulkString(b"mychannel")
            );
        }
        _ => panic!("Expected Push from SUBSCRIBE, got {:?}", response),
    }
}
