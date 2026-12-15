use anyhow::{anyhow, Context, Result};
use apple_codesign::{SigningSettings, UnifiedSigner};
use axum::{
    extract::{Multipart, Path},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json},
    routing::{get, post},
    Router,
};
use serde::Serialize;
use std::{
    fs,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path as StdPath, PathBuf},
};
use tower_http::{
    limit::RequestBodyLimitLayer,
    services::ServeDir,
};
use uuid::Uuid;

#[derive(Serialize)]
struct SignResponse {
    success: bool,
    message: String,
    install_url: Option<String>,
    direct_ipa_url: Option<String>,
    app_name: Option<String>,
    bundle_id: Option<String>,
}

fn data_root() -> PathBuf {
    #[cfg(target_os = "ios")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let documents = PathBuf::from(home).join("Documents");
            if fs::create_dir_all(&documents).is_ok() {
                return documents;
            }
        }
    }

    PathBuf::from("storage")
}

#[tokio::main]
#[allow(dead_code)]
async fn main() -> Result<()> {
    run_server().await
}

pub async fn run_server() -> Result<()> {
    let signed_dir = data_root().join("signed");
    fs::create_dir_all(&signed_dir)?;

    let app = Router::new()
        .route("/", get(index_page))
        .route("/api/sign", post(handle_sign))
        .route("/api/import", post(import_ipa))
        .route("/api/apps", get(list_apps))
        .route("/api/apps/:id/icon", get(app_icon))
        .route("/api/apps/:id/details", get(app_details))
        .route("/api/apps/:id/dylibs", get(app_dylibs))
        .route("/api/apps/:id/delete", post(delete_app))
        .route("/api/download", post(download_ipa))
        .route("/api/source", post(import_source))
        .route("/manifest/:id/manifest.plist", get(serve_manifest))
        .route("/logo.jpeg", get(logo))
        .nest_service("/files", ServeDir::new(signed_dir))
        .layer(RequestBodyLimitLayer::new(500 * 1024 * 1024));

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    println!("YoussefSign running at http://127.0.0.1:8080");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn detect_base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:8080");

    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| {
            if host.contains("localhost") || host.starts_with("127.") {
                "http"
            } else {
                "https"
            }
        });

    format!("{}://{}", proto, host)
}

async fn handle_sign(headers: HeaderMap, mut multipart: Multipart) -> impl IntoResponse {
    match process_upload(headers, &mut multipart).await {
        Ok(resp) => (StatusCode::OK, Json(resp)),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(SignResponse {
                success: false,
                message: format!("{:#}", err),
                install_url: None,
                direct_ipa_url: None,
                app_name: None,
                bundle_id: None,
            }),
        ),
    }
}

async fn process_upload(headers: HeaderMap, multipart: &mut Multipart) -> Result<SignResponse> {
    let temp_dir = tempfile::tempdir()?;
    let mut ipa_path: Option<PathBuf> = None;
    let mut p12_path: Option<PathBuf> = None;
    let mut prov_path: Option<PathBuf> = None;
    let mut p12_password = String::new();
    let mut custom_bundle_id = String::new();

    while let Some(field) = multipart.next_field().await? {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "ipa" => {
                let path = temp_dir.path().join("input.ipa");
                let data = field.bytes().await?;
                if !data.is_empty() {
                    fs::write(&path, &data)?;
                    ipa_path = Some(path);
                }
            }
            "p12" => {
                let path = temp_dir.path().join("cert.p12");
                let data = field.bytes().await?;
                if !data.is_empty() {
                    fs::write(&path, &data)?;
                    p12_path = Some(path);
                }
            }
            "mobileprovision" => {
                let path = temp_dir.path().join("profile.mobileprovision");
                let data = field.bytes().await?;
                if !data.is_empty() {
                    fs::write(&path, &data)?;
                    prov_path = Some(path);
                }
            }
            "password" => {
                p12_password = field.text().await.unwrap_or_default();
            }
            "bundle_id" => {
                custom_bundle_id = field.text().await.unwrap_or_default().trim().to_string();
            }
            _ => {}
        }
    }

    let ipa = ipa_path.ok_or_else(|| anyhow!("Please select an .ipa file."))?;
    let p12 = p12_path.ok_or_else(|| anyhow!("Please select a .p12 certificate file."))?;
    let prov = prov_path.ok_or_else(|| anyhow!("Please select a .mobileprovision file."))?;

    let job_id = Uuid::new_v4().to_string();
    let out_dir = data_root().join("signed").join(&job_id);
    fs::create_dir_all(&out_dir)?;
    let signed_ipa_path = out_dir.join("app.ipa");

    let (app_name, bundle_id) = tokio::task::spawn_blocking(move || {
        sign_ipa_bundle(&ipa, &p12, &p12_password, &prov, &signed_ipa_path, &custom_bundle_id)
    })
    .await??;

    let meta = serde_json::json!({
        "app_name": app_name,
        "bundle_id": bundle_id,
    });
    fs::write(out_dir.join("meta.json"), serde_json::to_string_pretty(&meta)?)?;

    let base_url = detect_base_url(&headers);
    let manifest_url = format!("{}/manifest/{}/manifest.plist", base_url, job_id);
    let direct_ipa_url = format!("{}/files/{}/app.ipa", base_url, job_id);
    let itms_url = format!(
        "itms-services://?action=download-manifest&url={}",
        urlencoding::encode(&manifest_url)
    );

    Ok(SignResponse {
        success: true,
        message: "Signed successfully! Tap Direct Install below.".into(),
        install_url: Some(itms_url),
        direct_ipa_url: Some(direct_ipa_url),
        app_name: Some(app_name),
        bundle_id: Some(bundle_id),
    })
}

fn sign_ipa_bundle(
    ipa_path: &StdPath,
    p12_path: &StdPath,
    p12_password: &str,
    prov_path: &StdPath,
    output_ipa: &StdPath,
    custom_bundle_id: &str,
) -> Result<(String, String)> {
    let extract_dir = tempfile::tempdir()?;
    let file = fs::File::open(ipa_path).context("Failed to open input IPA")?;
    let mut archive = zip::ZipArchive::new(file).context("Invalid IPA zip archive")?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let outpath = match entry.enclosed_name() {
            Some(path) => extract_dir.path().join(path),
            None => continue,
        };
        if entry.name().ends_with('/') {
            fs::create_dir_all(&outpath)?;
        } else {
            if let Some(p) = outpath.parent() {
                fs::create_dir_all(p)?;
            }
            let mut outfile = fs::File::create(&outpath)?;
            std::io::copy(&mut entry, &mut outfile)?;
        }
    }

    let payload_dir = extract_dir.path().join("Payload");
    let app_bundle = fs::read_dir(&payload_dir)
        .context("Missing Payload folder inside IPA")?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .ok_or_else(|| anyhow!("No .app bundle found inside Payload/"))?;

    fs::copy(prov_path, app_bundle.join("embedded.mobileprovision"))
        .context("Failed to embed .mobileprovision")?;

    let info_plist_path = app_bundle.join("Info.plist");
    let mut plist_val = plist::Value::from_file(&info_plist_path)
        .context("Failed to parse Info.plist inside .app")?;

    let mut app_name = "YoussefSign App".to_string();
    let mut bundle_id = "com.youssefsign.app".to_string();

    if let Some(dict) = plist_val.as_dictionary_mut() {
        if !custom_bundle_id.is_empty() {
            dict.insert(
                "CFBundleIdentifier".into(),
                plist::Value::String(custom_bundle_id.to_string()),
            );
        }
        if let Some(id) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string()) {
            bundle_id = id.to_string();
        }
        if let Some(name) = dict
            .get("CFBundleDisplayName")
            .or_else(|| dict.get("CFBundleName"))
            .and_then(|v| v.as_string())
        {
            app_name = name.to_string();
        }
    }
    plist_val.to_file_xml(&info_plist_path)?;

    let mut settings = SigningSettings::default();
    let p12_bytes = fs::read(p12_path).context("Failed to read .p12 certificate")?;
    let (certificate, private_key) =
        apple_codesign::cryptography::parse_pfx_data(&p12_bytes, p12_password)
            .context("Invalid .p12 certificate or wrong password")?;
    settings.set_signing_key(&private_key, certificate);
    settings.chain_apple_certificates();

    let signer = UnifiedSigner::new(settings);
    signer
        .sign_path_in_place(&app_bundle)
        .context("Code signing failed on .app bundle")?;

    let out_file = fs::File::create(output_ipa)?;
    let mut zip_writer = zip::ZipWriter::new(out_file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    for entry in walkdir(extract_dir.path())? {
        let rel = entry.strip_prefix(extract_dir.path())?;
        let name = rel.to_string_lossy().replace('\\', "/");
        if entry.is_dir() {
            zip_writer.add_directory(format!("{}/", name), options)?;
        } else {
            zip_writer.start_file(name, options)?;
            let mut f = fs::File::open(&entry)?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)?;
            zip_writer.write_all(&buf)?;
        }
    }
    zip_writer.finish()?;

    Ok((app_name, bundle_id))
}

fn walkdir(dir: &StdPath) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        out.push(path.clone());
        if path.is_dir() {
            out.extend(walkdir(&path)?);
        }
    }
    Ok(out)
}

async fn serve_manifest(headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let meta_path = data_root().join("signed").join(&id).join("meta.json");
    let meta = match fs::read_to_string(&meta_path) {
        Ok(contents) => contents,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "Signed app not found".to_string(),
            )
                .into_response();
        }
    };

    let meta: serde_json::Value = match serde_json::from_str(&meta) {
        Ok(meta) => meta,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                format!("Invalid signing metadata: {err}"),
            )
                .into_response();
        }
    };

    let app_name = meta
        .get("app_name")
        .and_then(|v| v.as_str())
        .unwrap_or("YoussefSign App");
    let bundle_id = meta
        .get("bundle_id")
        .and_then(|v| v.as_str())
        .unwrap_or("com.youssefsign.app");
    let base_url = detect_base_url(&headers);
    let ipa_url = format!("{base_url}/files/{id}/app.ipa");

    let escape_xml = |value: &str| {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };

    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>{ipa_url}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>{bundle_id}</string>
        <key>bundle-version</key>
        <string>1.0</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>{app_name}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#,
        ipa_url = escape_xml(&ipa_url),
        bundle_id = escape_xml(bundle_id),
        app_name = escape_xml(app_name),
    );

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        manifest,
    )
        .into_response()
}

async fn index_page() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("../index.html"),
    )
        .into_response()
}

async fn logo() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "image/jpeg")],
        include_bytes!("../IMG_1596.jpeg").as_slice(),
    )
        .into_response()
}

#[derive(Serialize)]
struct AppMeta {
    id: String,
    state: String,
    app_name: String,
    bundle_id: String,
    version: String,
    filename: String,
    size_mb: f64,
    has_icon: bool,
}

async fn import_ipa(mut multipart: Multipart) -> impl IntoResponse {
    let mut ipa: Option<(String, Vec<u8>)> = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "ipa" {
            let filename = field
                .file_name()
                .unwrap_or("Imported.ipa")
                .to_string();
            if let Ok(data) = field.bytes().await {
                if !data.is_empty() {
                    ipa = Some((filename, data.to_vec()));
                }
            }
        }
    }

    let (filename, data) = match ipa {
        Some(value) => value,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"success": false, "message": "Please select an .ipa file."})),
            )
                .into_response();
        }
    };

    let id = Uuid::new_v4().to_string();
    let dir = data_root().join("unsigned").join(&id);
    if let Err(err) = fs::create_dir_all(&dir) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"success": false, "message": err.to_string()}))).into_response();
    }
    if let Err(err) = fs::write(dir.join("app.ipa"), &data) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"success": false, "message": err.to_string()}))).into_response();
    }

    let (app_name, bundle_id, version, icon) = inspect_ipa(&data);
    if let Some(icon) = icon {
        let _ = fs::write(dir.join("icon.png"), icon);
    }
    let meta = serde_json::json!({
        "app_name": app_name,
        "bundle_id": bundle_id,
        "version": version,
        "filename": filename,
        "size_mb": (data.len() as f64 / 1_048_576.0)
    });
    let _ = fs::write(dir.join("meta.json"), serde_json::to_string_pretty(&meta).unwrap_or_default());
    (
        StatusCode::OK,
        Json(serde_json::json!({"success": true, "id": id})),
    )
        .into_response()
}

fn inspect_ipa(data: &[u8]) -> (String, String, String, Option<Vec<u8>>) {
    let mut app_name = "Imported App".to_string();
    let mut bundle_id = "com.example.app".to_string();
    let mut version = "1.0".to_string();
    let mut icon: Option<Vec<u8>> = None;

    if let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) {
        let mut plist_bytes = None;
        let mut png_candidates: Vec<(usize, Vec<u8>)> = Vec::new();
        for i in 0..archive.len() {
            if let Ok(mut entry) = archive.by_index(i) {
                let name = entry.name().to_string();
                if name.ends_with(".app/Info.plist") {
                    let mut bytes = Vec::new();
                    let _ = std::io::Read::read_to_end(&mut entry, &mut bytes);
                    plist_bytes = Some(bytes);
                } else if name.ends_with(".png") && name.contains(".app/") {
                    let mut bytes = Vec::new();
                    let _ = std::io::Read::read_to_end(&mut entry, &mut bytes);
                    if !bytes.is_empty() {
                        png_candidates.push((bytes.len(), bytes));
                    }
                }
            }
        }

        if let Some(bytes) = plist_bytes {
            if let Ok(value) = plist::Value::from_reader(std::io::Cursor::new(bytes)) {
                if let Some(dict) = value.as_dictionary() {
                    if let Some(name) = dict.get("CFBundleDisplayName").or_else(|| dict.get("CFBundleName")).and_then(|v| v.as_string()) {
                        app_name = name.to_string();
                    }
                    if let Some(id) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string()) {
                        bundle_id = id.to_string();
                    }
                    if let Some(v) = dict.get("CFBundleShortVersionString").or_else(|| dict.get("CFBundleVersion")).and_then(|v| v.as_string()) {
                        version = v.to_string();
                    }
                }
            }
        }

        if let Some((_, best)) = png_candidates.into_iter().max_by_key(|(size, _)| *size) {
            icon = Some(best);
        }
    }

    (app_name, bundle_id, version, icon)
}

async fn list_apps() -> impl IntoResponse {
    let mut apps = Vec::<AppMeta>::new();
    for state in ["unsigned", "signed"] {
        let root = data_root().join(state);
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let dir = entry.path();
                let id = dir.file_name().unwrap_or_default().to_string_lossy().to_string();
                let meta_path = dir.join("meta.json");
                let ipa_path = dir.join("app.ipa");
                if let Ok(text) = fs::read_to_string(meta_path) {
                    if let Ok(meta) = serde_json::from_str::<serde_json::Value>(&text) {
                        let size = meta.get("size_mb").and_then(|v| v.as_f64()).unwrap_or_else(|| {
                            fs::metadata(&ipa_path).map(|m| m.len() as f64 / 1_048_576.0).unwrap_or(0.0)
                        });
                        apps.push(AppMeta {
                            id,
                            state: state.to_string(),
                            app_name: meta.get("app_name").and_then(|v| v.as_str()).unwrap_or("Imported App").to_string(),
                            bundle_id: meta.get("bundle_id").and_then(|v| v.as_str()).unwrap_or("com.example.app").to_string(),
                            version: meta.get("version").and_then(|v| v.as_str()).unwrap_or("1.0").to_string(),
                            filename: meta.get("filename").and_then(|v| v.as_str()).unwrap_or("app.ipa").to_string(),
                            size_mb: size,
                            has_icon: dir.join("icon.png").exists(),
                        });
                    }
                }
            }
        }
    }
    Json(serde_json::json!({"success": true, "apps": apps}))
}

async fn app_icon(Path(id): Path<String>) -> impl IntoResponse {
    for state in ["unsigned", "signed"] {
        let icon = data_root().join(state).join(&id).join("icon.png");
        if icon.exists() {
            if let Ok(bytes) = fs::read(icon) {
                return (StatusCode::OK, [(header::CONTENT_TYPE, "image/png")], bytes).into_response();
            }
        }
    }
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Icon not found".to_string(),
    )
        .into_response()
}

async fn app_details(Path(id): Path<String>) -> impl IntoResponse {
    for state in ["unsigned", "signed"] {
        let dir = data_root().join(state).join(&id);
        if let Ok(meta) = fs::read_to_string(dir.join("meta.json")) {
            let mut value: serde_json::Value = serde_json::from_str(&meta).unwrap_or_else(|_| serde_json::json!({}));
            value["id"] = serde_json::json!(id);
            value["state"] = serde_json::json!(state);
            value["entitlements"] = serde_json::json!([]);
            value["provision_expiration"] = serde_json::json!(null);
            return (StatusCode::OK, Json(value)).into_response();
        }
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({"success": false, "message": "App not found"}))).into_response()
}

async fn app_dylibs(Path(id): Path<String>) -> impl IntoResponse {
    for state in ["unsigned", "signed"] {
        let ipa = data_root().join(state).join(&id).join("app.ipa");
        if let Ok(file) = fs::File::open(ipa) {
            if let Ok(mut archive) = zip::ZipArchive::new(file) {
                let mut items = Vec::<String>::new();
                for i in 0..archive.len() {
                    if let Ok(entry) = archive.by_index(i) {
                        let name = entry.name();
                        if name.ends_with(".dylib") || name.contains(".framework/") {
                            items.push(name.to_string());
                        }
                    }
                }
                return Json(serde_json::json!({"success": true, "dylibs": items})).into_response();
            }
        }
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({"success": false, "dylibs": []}))).into_response()
}

async fn delete_app(Path(id): Path<String>) -> impl IntoResponse {
    for state in ["unsigned", "signed"] {
        let dir = data_root().join(state).join(&id);
        if dir.exists() {
            let _ = fs::remove_dir_all(dir);
            return Json(serde_json::json!({"success": true})).into_response();
        }
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({"success": false, "message": "App not found"}))).into_response()
}

async fn download_ipa(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let url = match body.get("url").and_then(|v| v.as_str()) {
        Some(url) => url.to_string(),
        None => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"success": false, "message": "URL required"}))).into_response(),
    };
    let filename = url.split('/').next_back().unwrap_or("download.ipa").to_string();
    let response = match reqwest::get(&url).await {
        Ok(response) => response,
        Err(err) => return (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"success": false, "message": err.to_string()}))).into_response(),
    };
    let data = match response.bytes().await {
        Ok(data) => data,
        Err(err) => return (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"success": false, "message": err.to_string()}))).into_response(),
    };
    let id = Uuid::new_v4().to_string();
    let dir = data_root().join("unsigned").join(&id);
    if fs::create_dir_all(&dir).is_err() || fs::write(dir.join("app.ipa"), &data).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"success": false, "message": "Failed to save download"}))).into_response();
    }
    let (app_name, bundle_id, version, icon) = inspect_ipa(&data);
    if let Some(icon) = icon {
        let _ = fs::write(dir.join("icon.png"), icon);
    }
    let meta = serde_json::json!({"app_name": app_name, "bundle_id": bundle_id, "version": version, "filename": filename, "size_mb": data.len() as f64 / 1_048_576.0});
    let _ = fs::write(dir.join("meta.json"), serde_json::to_string_pretty(&meta).unwrap_or_default());
    Json(serde_json::json!({"success": true, "id": id})).into_response()
}

async fn import_source(Json(body): Json<serde_json::Value>) -> impl IntoResponse {
    let url = match body.get("url").and_then(|v| v.as_str()) {
        Some(url) => url,
        None => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"success": false, "message": "Source URL required"}))).into_response(),
    };
    match reqwest::get(url).await {
        Ok(response) => match response.json::<serde_json::Value>().await {
            Ok(value) => (StatusCode::OK, Json(value)).into_response(),
            Err(err) => (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"success": false, "message": err.to_string()}))).into_response(),
        },
        Err(err) => (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"success": false, "message": err.to_string()}))).into_response(),
    }
}
