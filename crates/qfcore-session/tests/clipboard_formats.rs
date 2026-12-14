//! Clipboard image/file-list cross-end formats: validation,
//! caps and file-list encoding fail closed.
use qfcore_session::wire::{
    clipboard_format, decode_clipboard_file_list, encode_clipboard_file_list,
    validate_clipboard_payload, CLIPBOARD_FILE_LIST_MAX_ENTRIES, CLIPBOARD_IMAGE_MAX_BYTES,
    PNG_SIGNATURE,
};

fn png(extra: usize) -> Vec<u8> {
    let mut v = PNG_SIGNATURE.to_vec();
    v.resize(PNG_SIGNATURE.len() + extra, 7);
    v
}

#[test]
fn image_png_signature_and_cap() {
    assert!(validate_clipboard_payload(clipboard_format::IMAGE, &png(16)).is_ok());
    assert_eq!(
        validate_clipboard_payload(clipboard_format::IMAGE, b"not a png at all"),
        Err("MALFORMED_FRAME")
    );
    assert_eq!(
        validate_clipboard_payload(clipboard_format::IMAGE, &png(CLIPBOARD_IMAGE_MAX_BYTES)),
        Err("FRAME_TOO_LARGE")
    );
}

#[test]
fn file_list_round_trip_and_refusals() {
    let paths = vec!["C:\\Users\\a\\x.txt".to_string(), "/tmp/y".to_string()];
    let encoded = encode_clipboard_file_list(&paths).unwrap();
    assert_eq!(decode_clipboard_file_list(&encoded).unwrap(), paths);
    assert!(validate_clipboard_payload(clipboard_format::FILE_LIST, &encoded).is_ok());
    // Trailing garbage, control chars, empty path, too many.
    let mut bad = encoded.clone();
    bad.push(0);
    assert_eq!(decode_clipboard_file_list(&bad), Err("MALFORMED_FRAME"));
    assert_eq!(
        encode_clipboard_file_list(&["a\nb".into()]),
        Err("MALFORMED_FRAME")
    );
    assert_eq!(
        encode_clipboard_file_list(&[String::new()]),
        Err("MALFORMED_FRAME")
    );
    let many = vec!["x".to_string(); CLIPBOARD_FILE_LIST_MAX_ENTRIES + 1];
    assert_eq!(encode_clipboard_file_list(&many), Err("FRAME_TOO_LARGE"));
    assert_eq!(decode_clipboard_file_list(&[0, 0]), Err("MALFORMED_FRAME"));
}

#[test]
fn unknown_format_and_text_still_gated() {
    assert_eq!(
        validate_clipboard_payload(9, b"x"),
        Err("CLIPBOARD_FORMAT_UNSUPPORTED")
    );
    assert!(validate_clipboard_payload(clipboard_format::TEXT, "héllo".as_bytes()).is_ok());
    assert_eq!(
        validate_clipboard_payload(clipboard_format::TEXT, &[0xff, 0xfe]),
        Err("MALFORMED_FRAME")
    );
}
