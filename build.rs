use std::{env, fs, path::Path};

struct Case {
    name: &'static str,
    frame: Vec<u8>,
    count: usize,
}

fn make_simple(n: usize) -> Vec<u8> {
    let mut v = vec![b'+'];
    v.extend((0..n).map(|i| b'a' + (i % 26) as u8));
    v.extend_from_slice(b"\r\n");
    v
}

fn make_bulk(n: usize) -> Vec<u8> {
    let mut v = format!("${n}\r\n").into_bytes();
    v.extend((0u8..=255).cycle().take(n));
    v.extend_from_slice(b"\r\n");
    v
}

fn make_array(elem_count: usize) -> Vec<u8> {
    let mut v = format!("*{elem_count}\r\n").into_bytes();
    for i in 0..elem_count {
        v.extend_from_slice(format!(":{i}\r\n").as_bytes());
    }
    v
}

fn make_verbatim(n: usize) -> Vec<u8> {
    let mut v = format!("={}\r\n", 4 + n).into_bytes();
    v.extend_from_slice(b"txt:");
    v.extend((0u8..=255).cycle().take(n));
    v.extend_from_slice(b"\r\n");
    v
}

fn main() {
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("bench_cases");
    fs::create_dir_all(&out).unwrap();

    let cases = vec![
        Case {
            name: "null_10k",
            frame: b"_\r\n".to_vec(),
            count: 10_000,
        },
        Case {
            name: "boolean_10k",
            frame: b"#t\r\n".to_vec(),
            count: 10_000,
        },
        Case {
            name: "integer_1k",
            frame: b":1000000\r\n".to_vec(),
            count: 1_000,
        },
        Case {
            name: "double_1k",
            frame: b",3.141592653589793\r\n".to_vec(),
            count: 1_000,
        },
        Case {
            name: "simple_string_8b_1k",
            frame: make_simple(8),
            count: 1_000,
        },
        Case {
            name: "simple_string_64b_1k",
            frame: make_simple(64),
            count: 1_000,
        },
        Case {
            name: "bulk_string_8b_1k",
            frame: make_bulk(8),
            count: 1_000,
        },
        Case {
            name: "bulk_string_64b_1k",
            frame: make_bulk(64),
            count: 1_000,
        },
        Case {
            name: "bulk_string_1kb_100",
            frame: make_bulk(1_024),
            count: 100,
        },
        Case {
            name: "bulk_string_64kb_10",
            frame: make_bulk(65_536),
            count: 10,
        },
        Case {
            name: "verbatim_64b_1k",
            frame: make_verbatim(64),
            count: 1_000,
        },
        Case {
            name: "verbatim_1kb_100",
            frame: make_verbatim(1_024),
            count: 100,
        },
        Case {
            name: "array_10elems_1k",
            frame: make_array(10),
            count: 1_000,
        },
        Case {
            name: "array_100elems_100",
            frame: make_array(100),
            count: 100,
        },
    ];

    for case in &cases {
        fs::write(
            out.join(format!("{}.bin", case.name)),
            case.frame.repeat(case.count),
        )
        .unwrap();
    }
}
