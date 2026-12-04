//! Ports of `typescript/tests/unit/internal/utils/mimetype-lookup.test.ts`.
//!
//! Generated from the TS cases; non-string inputs are not ported.

use crate::util::mimetype::lookup_mime_type;

#[test]
fn empty_and_whitespace_strings_should_return_false_for_empty_string() {
    // mimetype-lookup.test.ts:55
    assert_eq!(lookup_mime_type(""), None);
}

#[test]
fn paths_without_extension_should_return_false_for_path_without_extension() {
    // mimetype-lookup.test.ts:61
    assert_eq!(lookup_mime_type("/path/to/json"), None);
}

#[test]
fn paths_without_extension_should_return_false_for_windows_path_without_extension() {
    // mimetype-lookup.test.ts:65
    assert_eq!(lookup_mime_type("C:\\Users\\file"), None);
}

#[test]
fn paths_without_extension_should_return_false_for_relative_path_without_extension() {
    // mimetype-lookup.test.ts:69
    assert_eq!(lookup_mime_type("./folder/document"), None);
}

#[test]
fn dotfiles_without_extension_should_return_false_for_dotfile_without_extension_in_path() {
    // mimetype-lookup.test.ts:75
    assert_eq!(lookup_mime_type("/path/to/.json"), None);
}

#[test]
fn dotfiles_without_extension_should_return_false_for_dotfile_in_current_directory() {
    // mimetype-lookup.test.ts:79
    assert_eq!(lookup_mime_type(".gitignore"), None);
}

#[test]
fn dotfiles_without_extension_should_return_false_for_windows_dotfile_path() {
    // mimetype-lookup.test.ts:83
    assert_eq!(lookup_mime_type("C:\\Users\\.config"), None);
}

#[test]
fn dotfiles_without_extension_should_return_false_for_dot_prefixed_extension_treated_as_dotfile() {
    // mimetype-lookup.test.ts:87
    assert_eq!(lookup_mime_type(".pdf"), None);
    assert_eq!(lookup_mime_type(".html"), None);
    assert_eq!(lookup_mime_type(".json"), None);
}

#[test]
fn trailing_dot_with_no_extension_should_return_false_for_filename_with_trailing_dot() {
    // mimetype-lookup.test.ts:97
    assert_eq!(lookup_mime_type("file."), None);
}

#[test]
fn trailing_dot_with_no_extension_should_return_false_for_path_with_trailing_dot() {
    // mimetype-lookup.test.ts:101
    assert_eq!(lookup_mime_type("/path/to/file."), None);
}

#[test]
fn trailing_dot_with_no_extension_should_return_false_for_single_dot() {
    // mimetype-lookup.test.ts:105
    assert_eq!(lookup_mime_type("."), None);
}

#[test]
fn trailing_dot_with_no_extension_should_return_false_for_double_dot() {
    // mimetype-lookup.test.ts:110
    assert_eq!(lookup_mime_type(".."), None);
}

#[test]
fn unknown_extensions_should_return_false_for_unknown_extension() {
    // mimetype-lookup.test.ts:117
    assert_eq!(lookup_mime_type("file.unknown123"), None);
}

#[test]
fn unknown_extensions_should_return_false_for_made_up_bare_extension() {
    // mimetype-lookup.test.ts:121
    assert_eq!(lookup_mime_type("xyz789"), None);
}

#[test]
fn extension_without_leading_dot_bare_extension_should_resolve_bare_extension() {
    // mimetype-lookup.test.ts:129
    assert_eq!(lookup_mime_type("html"), Some("text/html"));
    assert_eq!(lookup_mime_type("pdf"), Some("application/pdf"));
    assert_eq!(lookup_mime_type("json"), Some("application/json"));
}

#[test]
fn case_insensitivity_should_resolve_uppercase_bare_extensions() {
    // mimetype-lookup.test.ts:137
    assert_eq!(lookup_mime_type("HTML"), Some("text/html"));
    assert_eq!(lookup_mime_type("PDF"), Some("application/pdf"));
    assert_eq!(lookup_mime_type("JSON"), Some("application/json"));
}

#[test]
fn case_insensitivity_should_resolve_mixed_case_bare_extensions() {
    // mimetype-lookup.test.ts:143
    assert_eq!(lookup_mime_type("HtMl"), Some("text/html"));
    assert_eq!(lookup_mime_type("PdF"), Some("application/pdf"));
    assert_eq!(lookup_mime_type("JsOn"), Some("application/json"));
}

#[test]
fn case_insensitivity_should_resolve_uppercase_in_file_paths() {
    // mimetype-lookup.test.ts:149
    assert_eq!(
        lookup_mime_type("/path/to/FILE.PDF"),
        Some("application/pdf")
    );
    assert_eq!(
        lookup_mime_type("C:\\Users\\Document.DOCX"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    );
}

#[test]
fn full_file_paths_should_extract_extension_from_unix_paths() {
    // mimetype-lookup.test.ts:158
    assert_eq!(
        lookup_mime_type("/path/to/document.pdf"),
        Some("application/pdf")
    );
    assert_eq!(
        lookup_mime_type("/var/log/data.json"),
        Some("application/json")
    );
}

#[test]
fn full_file_paths_should_extract_extension_from_windows_paths() {
    // mimetype-lookup.test.ts:163
    assert_eq!(
        lookup_mime_type("C:\\Users\\Documents\\file.docx"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    );
}

#[test]
fn full_file_paths_should_extract_extension_from_relative_paths() {
    // mimetype-lookup.test.ts:169
    assert_eq!(lookup_mime_type("./folder/image.png"), Some("image/png"));
    assert_eq!(lookup_mime_type("../parent/video.mp4"), Some("video/mp4"));
}

#[test]
fn full_file_paths_should_handle_filenames_with_multiple_dots() {
    // mimetype-lookup.test.ts:174
    assert_eq!(
        lookup_mime_type("file.backup.2024.pdf"),
        Some("application/pdf")
    );
    assert_eq!(lookup_mime_type("archive.tar.gz"), Some("application/gzip"));
}

#[test]
fn pdf_documents_should_resolve_pdf_extension() {
    // mimetype-lookup.test.ts:183
    assert_eq!(lookup_mime_type("pdf"), Some("application/pdf"));
    assert_eq!(lookup_mime_type("document.pdf"), Some("application/pdf"));
}

#[test]
fn microsoft_office_documents_should_resolve_word_documents() {
    // mimetype-lookup.test.ts:190
    assert_eq!(lookup_mime_type("doc"), Some("application/msword"));
    assert_eq!(lookup_mime_type("file.doc"), Some("application/msword"));
    assert_eq!(
        lookup_mime_type("docx"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    );
    assert_eq!(
        lookup_mime_type("file.docx"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    );
}

#[test]
fn microsoft_office_documents_should_resolve_excel_spreadsheets() {
    // mimetype-lookup.test.ts:201
    assert_eq!(lookup_mime_type("xls"), Some("application/vnd.ms-excel"));
    assert_eq!(
        lookup_mime_type("file.xls"),
        Some("application/vnd.ms-excel")
    );
    assert_eq!(
        lookup_mime_type("xlsx"),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    );
    assert_eq!(
        lookup_mime_type("file.xlsx"),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    );
}

#[test]
fn microsoft_office_documents_should_resolve_powerpoint_presentations() {
    // mimetype-lookup.test.ts:212
    assert_eq!(
        lookup_mime_type("ppt"),
        Some("application/vnd.ms-powerpoint")
    );
    assert_eq!(
        lookup_mime_type("file.ppt"),
        Some("application/vnd.ms-powerpoint")
    );
    assert_eq!(
        lookup_mime_type("pptx"),
        Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
    );
    assert_eq!(
        lookup_mime_type("file.pptx"),
        Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
    );
}

#[test]
fn opendocument_formats_should_resolve_opendocument_text() {
    // mimetype-lookup.test.ts:225
    assert_eq!(
        lookup_mime_type("odt"),
        Some("application/vnd.oasis.opendocument.text")
    );
    assert_eq!(
        lookup_mime_type("file.odt"),
        Some("application/vnd.oasis.opendocument.text")
    );
}

#[test]
fn opendocument_formats_should_resolve_opendocument_spreadsheet() {
    // mimetype-lookup.test.ts:230
    assert_eq!(
        lookup_mime_type("ods"),
        Some("application/vnd.oasis.opendocument.spreadsheet")
    );
    assert_eq!(
        lookup_mime_type("file.ods"),
        Some("application/vnd.oasis.opendocument.spreadsheet")
    );
}

#[test]
fn opendocument_formats_should_resolve_opendocument_presentation() {
    // mimetype-lookup.test.ts:235
    assert_eq!(
        lookup_mime_type("odp"),
        Some("application/vnd.oasis.opendocument.presentation")
    );
    assert_eq!(
        lookup_mime_type("file.odp"),
        Some("application/vnd.oasis.opendocument.presentation")
    );
}

#[test]
fn images_should_resolve_jpeg_images() {
    // mimetype-lookup.test.ts:242
    assert_eq!(lookup_mime_type("jpg"), Some("image/jpeg"));
    assert_eq!(lookup_mime_type("file.jpg"), Some("image/jpeg"));
    assert_eq!(lookup_mime_type("jpeg"), Some("image/jpeg"));
    assert_eq!(lookup_mime_type("file.jpeg"), Some("image/jpeg"));
}

#[test]
fn images_should_resolve_png_images() {
    // mimetype-lookup.test.ts:249
    assert_eq!(lookup_mime_type("png"), Some("image/png"));
    assert_eq!(lookup_mime_type("file.png"), Some("image/png"));
}

#[test]
fn images_should_resolve_gif_images() {
    // mimetype-lookup.test.ts:254
    assert_eq!(lookup_mime_type("gif"), Some("image/gif"));
    assert_eq!(lookup_mime_type("file.gif"), Some("image/gif"));
}

#[test]
fn images_should_resolve_bmp_images() {
    // mimetype-lookup.test.ts:259
    assert_eq!(lookup_mime_type("bmp"), Some("image/bmp"));
    assert_eq!(lookup_mime_type("file.bmp"), Some("image/bmp"));
}

#[test]
fn images_should_resolve_tiff_images() {
    // mimetype-lookup.test.ts:264
    assert_eq!(lookup_mime_type("tif"), Some("image/tiff"));
    assert_eq!(lookup_mime_type("file.tif"), Some("image/tiff"));
    assert_eq!(lookup_mime_type("tiff"), Some("image/tiff"));
    assert_eq!(lookup_mime_type("file.tiff"), Some("image/tiff"));
}

#[test]
fn images_should_resolve_webp_images() {
    // mimetype-lookup.test.ts:271
    assert_eq!(lookup_mime_type("webp"), Some("image/webp"));
    assert_eq!(lookup_mime_type("file.webp"), Some("image/webp"));
}

#[test]
fn images_should_resolve_svg_images() {
    // mimetype-lookup.test.ts:276
    assert_eq!(lookup_mime_type("svg"), Some("image/svg+xml"));
    assert_eq!(lookup_mime_type("file.svg"), Some("image/svg+xml"));
}

#[test]
fn images_should_resolve_heic_heif_images_iphone() {
    // mimetype-lookup.test.ts:281
    assert_eq!(lookup_mime_type("heic"), Some("image/heic"));
    assert_eq!(lookup_mime_type("file.heic"), Some("image/heic"));
    assert_eq!(lookup_mime_type("heif"), Some("image/heif"));
    assert_eq!(lookup_mime_type("file.heif"), Some("image/heif"));
}

#[test]
fn audio_files_should_resolve_mp3_audio() {
    // mimetype-lookup.test.ts:290
    assert_eq!(lookup_mime_type("mp3"), Some("audio/mpeg"));
    assert_eq!(lookup_mime_type("file.mp3"), Some("audio/mpeg"));
}

#[test]
fn audio_files_should_resolve_wav_audio() {
    // mimetype-lookup.test.ts:295
    assert_eq!(lookup_mime_type("wav"), Some("audio/wav"));
    assert_eq!(lookup_mime_type("file.wav"), Some("audio/wav"));
}

#[test]
fn audio_files_should_resolve_m4a_audio_iphone_voice_memos() {
    // mimetype-lookup.test.ts:300
    assert_eq!(lookup_mime_type("m4a"), Some("audio/mp4"));
    assert_eq!(lookup_mime_type("file.m4a"), Some("audio/mp4"));
}

#[test]
fn audio_files_should_resolve_aac_audio() {
    // mimetype-lookup.test.ts:305
    assert_eq!(lookup_mime_type("aac"), Some("audio/aac"));
    assert_eq!(lookup_mime_type("file.aac"), Some("audio/aac"));
}

#[test]
fn audio_files_should_resolve_ogg_audio() {
    // mimetype-lookup.test.ts:310
    assert_eq!(lookup_mime_type("ogg"), Some("audio/ogg"));
    assert_eq!(lookup_mime_type("file.ogg"), Some("audio/ogg"));
}

#[test]
fn audio_files_should_resolve_wma_audio() {
    // mimetype-lookup.test.ts:315
    assert_eq!(lookup_mime_type("wma"), Some("audio/x-ms-wma"));
    assert_eq!(lookup_mime_type("file.wma"), Some("audio/x-ms-wma"));
}

#[test]
fn audio_files_should_resolve_flac_audio() {
    // mimetype-lookup.test.ts:320
    assert_eq!(lookup_mime_type("flac"), Some("audio/flac"));
    assert_eq!(lookup_mime_type("file.flac"), Some("audio/flac"));
}

#[test]
fn video_files_should_resolve_mp4_video() {
    // mimetype-lookup.test.ts:327
    assert_eq!(lookup_mime_type("mp4"), Some("video/mp4"));
    assert_eq!(lookup_mime_type("file.mp4"), Some("video/mp4"));
}

#[test]
fn video_files_should_resolve_mov_video_iphone() {
    // mimetype-lookup.test.ts:332
    assert_eq!(lookup_mime_type("mov"), Some("video/quicktime"));
    assert_eq!(lookup_mime_type("file.mov"), Some("video/quicktime"));
}

#[test]
fn video_files_should_resolve_avi_video() {
    // mimetype-lookup.test.ts:337
    assert_eq!(lookup_mime_type("avi"), Some("video/x-msvideo"));
    assert_eq!(lookup_mime_type("file.avi"), Some("video/x-msvideo"));
}

#[test]
fn video_files_should_resolve_wmv_video() {
    // mimetype-lookup.test.ts:342
    assert_eq!(lookup_mime_type("wmv"), Some("video/x-ms-wmv"));
    assert_eq!(lookup_mime_type("file.wmv"), Some("video/x-ms-wmv"));
}

#[test]
fn video_files_should_resolve_mkv_video() {
    // mimetype-lookup.test.ts:347
    assert_eq!(lookup_mime_type("mkv"), Some("video/x-matroska"));
    assert_eq!(lookup_mime_type("file.mkv"), Some("video/x-matroska"));
}

#[test]
fn video_files_should_resolve_webm_video() {
    // mimetype-lookup.test.ts:352
    assert_eq!(lookup_mime_type("webm"), Some("video/webm"));
    assert_eq!(lookup_mime_type("file.webm"), Some("video/webm"));
}

#[test]
fn video_files_should_resolve_m4v_video() {
    // mimetype-lookup.test.ts:357
    assert_eq!(lookup_mime_type("m4v"), Some("video/x-m4v"));
    assert_eq!(lookup_mime_type("file.m4v"), Some("video/x-m4v"));
}

#[test]
fn video_files_should_resolve_3gp_video_older_phones() {
    // mimetype-lookup.test.ts:362
    assert_eq!(lookup_mime_type("3gp"), Some("video/3gpp"));
    assert_eq!(lookup_mime_type("file.3gp"), Some("video/3gpp"));
}

#[test]
fn video_files_should_resolve_ts_video_dashcam() {
    // mimetype-lookup.test.ts:367
    assert_eq!(lookup_mime_type("ts"), Some("video/mp2t"));
    assert_eq!(lookup_mime_type("file.ts"), Some("video/mp2t"));
}

#[test]
fn text_and_data_files_should_resolve_plain_text() {
    // mimetype-lookup.test.ts:374
    assert_eq!(lookup_mime_type("txt"), Some("text/plain"));
    assert_eq!(lookup_mime_type("file.txt"), Some("text/plain"));
}

#[test]
fn text_and_data_files_should_resolve_csv() {
    // mimetype-lookup.test.ts:379
    assert_eq!(lookup_mime_type("csv"), Some("text/csv"));
    assert_eq!(lookup_mime_type("file.csv"), Some("text/csv"));
}

#[test]
fn text_and_data_files_should_resolve_json() {
    // mimetype-lookup.test.ts:384
    assert_eq!(lookup_mime_type("json"), Some("application/json"));
    assert_eq!(lookup_mime_type("file.json"), Some("application/json"));
}

#[test]
fn text_and_data_files_should_resolve_xml() {
    // mimetype-lookup.test.ts:389
    assert_eq!(lookup_mime_type("xml"), Some("application/xml"));
    assert_eq!(lookup_mime_type("file.xml"), Some("application/xml"));
}

#[test]
fn text_and_data_files_should_resolve_html() {
    // mimetype-lookup.test.ts:394
    assert_eq!(lookup_mime_type("html"), Some("text/html"));
    assert_eq!(lookup_mime_type("file.html"), Some("text/html"));
    assert_eq!(lookup_mime_type("htm"), Some("text/html"));
    assert_eq!(lookup_mime_type("file.htm"), Some("text/html"));
}

#[test]
fn text_and_data_files_should_resolve_rtf() {
    // mimetype-lookup.test.ts:401
    assert_eq!(lookup_mime_type("rtf"), Some("application/rtf"));
    assert_eq!(lookup_mime_type("file.rtf"), Some("application/rtf"));
}

#[test]
fn archive_files_should_resolve_zip_archives() {
    // mimetype-lookup.test.ts:408
    assert_eq!(lookup_mime_type("zip"), Some("application/zip"));
    assert_eq!(lookup_mime_type("file.zip"), Some("application/zip"));
}

#[test]
fn archive_files_should_resolve_gzip_archives() {
    // mimetype-lookup.test.ts:413
    assert_eq!(lookup_mime_type("gz"), Some("application/gzip"));
    assert_eq!(lookup_mime_type("file.gz"), Some("application/gzip"));
    assert_eq!(lookup_mime_type("gzip"), Some("application/gzip"));
    assert_eq!(lookup_mime_type("file.gzip"), Some("application/gzip"));
}

#[test]
fn archive_files_should_resolve_tar_archives() {
    // mimetype-lookup.test.ts:420
    assert_eq!(lookup_mime_type("tar"), Some("application/x-tar"));
    assert_eq!(lookup_mime_type("file.tar"), Some("application/x-tar"));
}

#[test]
fn archive_files_should_resolve_7z_archives() {
    // mimetype-lookup.test.ts:425
    assert_eq!(lookup_mime_type("7z"), Some("application/x-7z-compressed"));
    assert_eq!(
        lookup_mime_type("file.7z"),
        Some("application/x-7z-compressed")
    );
}

#[test]
fn archive_files_should_resolve_rar_archives() {
    // mimetype-lookup.test.ts:430
    assert_eq!(lookup_mime_type("rar"), Some("application/vnd.rar"));
    assert_eq!(lookup_mime_type("file.rar"), Some("application/vnd.rar"));
}

#[test]
fn email_files_should_resolve_eml_files() {
    // mimetype-lookup.test.ts:437
    assert_eq!(lookup_mime_type("eml"), Some("message/rfc822"));
    assert_eq!(lookup_mime_type("file.eml"), Some("message/rfc822"));
}

#[test]
fn email_files_should_resolve_msg_files_outlook() {
    // mimetype-lookup.test.ts:442
    assert_eq!(lookup_mime_type("msg"), Some("application/vnd.ms-outlook"));
    assert_eq!(
        lookup_mime_type("file.msg"),
        Some("application/vnd.ms-outlook")
    );
}

#[test]
fn insurance_industry_formats_should_resolve_al3_files_acord() {
    // mimetype-lookup.test.ts:449
    assert_eq!(lookup_mime_type("al3"), Some("application/x-al3"));
    assert_eq!(lookup_mime_type("file.al3"), Some("application/x-al3"));
}

#[test]
fn insurance_industry_formats_should_resolve_tt2_files_turbotag() {
    // mimetype-lookup.test.ts:454
    assert_eq!(lookup_mime_type("tt2"), Some("application/x-turbotag"));
    assert_eq!(lookup_mime_type("file.tt2"), Some("application/x-turbotag"));
}

#[test]
fn insurance_industry_formats_should_resolve_acord_xml_files() {
    // mimetype-lookup.test.ts:459
    assert_eq!(lookup_mime_type("acord"), Some("application/xml"));
    assert_eq!(lookup_mime_type("file.acord"), Some("application/xml"));
}

#[test]
fn insurance_industry_formats_should_resolve_idx_index_files() {
    // mimetype-lookup.test.ts:464
    assert_eq!(lookup_mime_type("idx"), Some("application/x-index"));
    assert_eq!(lookup_mime_type("file.idx"), Some("application/x-index"));
}

#[test]
fn edi_formats_should_resolve_generic_edi_files() {
    // mimetype-lookup.test.ts:471
    assert_eq!(lookup_mime_type("edi"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.edi"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("x12"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.x12"), Some("application/EDI-X12"));
}

#[test]
fn edi_formats_should_resolve_healthcare_edi_files() {
    // mimetype-lookup.test.ts:478
    assert_eq!(lookup_mime_type("837"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.837"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("835"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.835"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("834"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.834"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("270"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.270"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("271"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.271"), Some("application/EDI-X12"));
}

#[test]
fn edi_formats_should_resolve_business_edi_files() {
    // mimetype-lookup.test.ts:491
    assert_eq!(lookup_mime_type("820"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.820"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("850"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.850"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("856"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.856"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("810"), Some("application/EDI-X12"));
    assert_eq!(lookup_mime_type("file.810"), Some("application/EDI-X12"));
}

#[test]
fn financial_data_formats_should_resolve_ofx_files() {
    // mimetype-lookup.test.ts:504
    assert_eq!(lookup_mime_type("ofx"), Some("application/x-ofx"));
    assert_eq!(lookup_mime_type("file.ofx"), Some("application/x-ofx"));
}

#[test]
fn financial_data_formats_should_resolve_qfx_files_quicken() {
    // mimetype-lookup.test.ts:509
    assert_eq!(lookup_mime_type("qfx"), Some("application/x-qfx"));
    assert_eq!(lookup_mime_type("file.qfx"), Some("application/x-qfx"));
}

#[test]
fn financial_data_formats_should_resolve_qbo_files_quickbooks_online() {
    // mimetype-lookup.test.ts:514
    assert_eq!(lookup_mime_type("qbo"), Some("application/x-qbo"));
    assert_eq!(lookup_mime_type("file.qbo"), Some("application/x-qbo"));
}

#[test]
fn financial_data_formats_should_resolve_qif_files_quicken_interchange() {
    // mimetype-lookup.test.ts:519
    assert_eq!(lookup_mime_type("qif"), Some("application/x-qif"));
    assert_eq!(lookup_mime_type("file.qif"), Some("application/x-qif"));
}

#[test]
fn financial_data_formats_should_resolve_iif_files_intuit_interchange() {
    // mimetype-lookup.test.ts:524
    assert_eq!(lookup_mime_type("iif"), Some("text/plain"));
    assert_eq!(lookup_mime_type("file.iif"), Some("text/plain"));
}

#[test]
fn database_formats_should_resolve_mdb_files_access() {
    // mimetype-lookup.test.ts:531
    assert_eq!(lookup_mime_type("mdb"), Some("application/x-msaccess"));
    assert_eq!(lookup_mime_type("file.mdb"), Some("application/x-msaccess"));
}

#[test]
fn database_formats_should_resolve_accdb_files_access_2007() {
    // mimetype-lookup.test.ts:536
    assert_eq!(lookup_mime_type("accdb"), Some("application/x-msaccess"));
    assert_eq!(
        lookup_mime_type("file.accdb"),
        Some("application/x-msaccess")
    );
}

#[test]
fn database_formats_should_resolve_dbf_files_dbase() {
    // mimetype-lookup.test.ts:541
    assert_eq!(lookup_mime_type("dbf"), Some("application/x-dbf"));
    assert_eq!(lookup_mime_type("file.dbf"), Some("application/x-dbf"));
}

#[test]
fn real_world_file_path_scenarios_should_handle_typical_document_paths() {
    // mimetype-lookup.test.ts:549
    assert_eq!(
        lookup_mime_type("/home/user/Documents/claim-form.pdf"),
        Some("application/pdf")
    );
    assert_eq!(
        lookup_mime_type("C:\\Claims\\2024\\damage-photos.zip"),
        Some("application/zip")
    );
}

#[test]
fn real_world_file_path_scenarios_should_handle_paths_with_spaces_when_passed_as_string() {
    // mimetype-lookup.test.ts:554
    assert_eq!(
        lookup_mime_type("/path/to/my document.pdf"),
        Some("application/pdf")
    );
    assert_eq!(
        lookup_mime_type("C:\\My Documents\\report.xlsx"),
        Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    );
}

#[test]
fn real_world_file_path_scenarios_should_handle_paths_with_special_characters() {
    // mimetype-lookup.test.ts:561
    assert_eq!(
        lookup_mime_type("/path/to/file-with-dashes.pdf"),
        Some("application/pdf")
    );
    assert_eq!(
        lookup_mime_type("/path/to/file_with_underscores.pdf"),
        Some("application/pdf")
    );
    assert_eq!(
        lookup_mime_type("/path/to/file(1).pdf"),
        Some("application/pdf")
    );
}

#[test]
fn real_world_file_path_scenarios_should_handle_network_paths() {
    // mimetype-lookup.test.ts:567
    assert_eq!(
        lookup_mime_type("\\\\server\\share\\document.docx"),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    );
}

#[test]
fn real_world_file_path_scenarios_should_handle_dotfiles_with_extensions_in_paths() {
    // mimetype-lookup.test.ts:573
    assert_eq!(
        lookup_mime_type("/path/to/.config.json"),
        Some("application/json")
    );
    assert_eq!(
        lookup_mime_type("/path/to/.backup.pdf"),
        Some("application/pdf")
    );
}
