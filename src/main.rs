use anyhow::{anyhow, Context, Result};
use apple_codesign::{SigningSettings, UnifiedSigner};
use axum::{
    extract::{Multipart, Path},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json},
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
    services::{ServeDir, ServeFile},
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

#[tokio::main]
async fn main() -> Result<()> {
    fs::create_dir_all("storage/signed")?;
    let app = Router::new()
        .route("/", get(index_page))
        .route("/api/sign", post(handle_sign))
        .route("/manifest/:id/manifest.plist", get(serve_manifest))
        .route_service("/logo.jpeg", ServeFile::new("IMG_1596.jpeg"))
        .nest_service("/files", ServeDir::new("storage/signed"))
        .layer(RequestBodyLimitLayer::new(500 * 1024 * 1024));

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    println!("YoussefSign running at http://0.0.0");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn index_page() -> Html<&'static str> {
    Html(include_str!("../index.html"))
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
        .unwrap_or("https");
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
                let p = temp_dir.path().join("input.ipa");
                let d = field.bytes().await?;
                if !d.is_empty() { fs::write(&p, &d)?; ipa_path = Some(p); }
            }
            "p12" => {
                let p = temp_dir.path().join("cert.p12");
                let d = field.bytes().await?;
                if !d.is_empty() { fs::write(&p, &d)?; p12_path = Some(p); }
            }
            "mobileprovision" => {
                let p = temp_dir.path().join("profile.mobileprovision");
                let d = field.bytes().await?;
                if !d.is_empty() { fs::write(&p, &d)?; prov_path = Some(p); }
            }
            "password" => { p12_password = field.text().await.unwrap_or_default(); }
            "bundle_id" => { custom_bundle_id = field.text().await.unwrap_or_default().trim().to_string(); }
            _ => {}
        }
    }

    let ipa = ipa_path.ok_or_else(|| anyhow!("Please select an .ipa file."))?;
    let p12 = p12_path.ok_or_else(|| anyhow!("Please select a .p12 certificate."))?;
    let prov = prov_path.ok_or_else(|| anyhow!("Please select a .mobileprovision file."))?;

    let job_id = Uuid::new_v4().to_string();
    let out_dir = PathBuf::from("storage/signed").join(&job_id);
    fs::create_dir_all(&out_dir)?;
    let signed_ipa_path = out_dir.join("app.ipa");

    let (app_name, bundle_id) = tokio::task::spawn_blocking(move || {
        sign_ipa_bundle(&ipa, &p12, &p12_password, &prov, &signed_ipa_path, &custom_bundle_id)
    })
    .await??;

    let meta = serde_json::json!({ "app_name": app_name, "bundle_id": bundle_id });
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
        message: "Signed successfully!".into(),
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
    let file = fs::File::open(ipa_path)?;
    let mut archive = zip::ZipArchive::new(file)?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let outpath = match entry.enclosed_name() {
            Some(path) => extract_dir.path().join(path),
            None => continue,
        };
        if entry.name().ends_with('/') {
            fs::create_dir_all(&outpath)?;
        } else {
            if let Some(p) = outpath.parent() { fs::create_dir_all(p)?; }
            let mut outfile = fs::File::create(&outpath)?;
            std::io::copy(&mut entry, &mut outfile)?;
        }
    }

    let payload_dir = extract_dir.path().join("Payload");
    let app_bundle = fs::read_dir(&payload_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .ok_or_else(|| anyhow!("No .app bundle found inside Payload/"))?;

    fs::copy(prov_path, app_bundle.join("embedded.mobileprovision"))?;

    let info_plist_path = app_bundle.join("Info.plist");
    let mut plist_val = plist::Value::from_file(&info_plist_path)?;
    let mut app_name = "YoussefSign App".to_string();
    let mut bundle_id = "com.youssefsign.app".to_string();

    if let Some(dict) = plist_val.as_dictionary_mut() {
        if !custom_bundle_id.is_empty() {
            dict.insert("CFBundleIdentifier".into(), plist::Value::String(custom_bundle_id.to_string()));
        }
        if let Some(id) = dict.get("CFBundleIdentifier").and_then(|v| v.as_string()) {
            bundle_id = id.to_string();
        }
        if let Some(name) = dict.get("CFBundleDisplayName").or_else(|| dict.get("CFBundleName")).and_then(|v| v.as_string()) {
            app_name = name.to_string();
        }
    }
    plist_val.to_file_xml(&info_plist_path)?;

    let mut settings = SigningSettings::default();
    settings.import_p12(&fs::read(p12_path)?, p12_password)?;
    settings.set_provisioning_profile_data(&fs::read(prov_path)?)?;
    UnifiedSigner::new(settings).sign_path_in_place(&app_bundle)?;

    let out_file = fs::File::create(output_ipa)?;
    let mut zip_writer = zip::ZipWriter::new(out_file);
    let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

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
        if path.is_dir() { out.extend(walkdir(&path)?); }
    }
    Ok(out)
}

async fn serve_manifest(headers: HeaderMap, Path(id): Path<String>) -> impl IntoResponse {
    let meta_path = PathBuf::from("storage/signed").join(&id).join("meta.json");
    let meta_str = match fs::read_to_string(&meta_path) {
        Ok(s) => s,
        Err(_) => return (StatusCode::NOT_FOUND, "Manifest not found").into_response(),
    };
    let meta: serde_json::Value = serde_json::from_str(&meta_str).unwrap_or_default();
    let app_name = meta["app_name"].as_str().unwrap_or("App").to_string();
    let bundle_id = meta["bundle_id"].as_str().unwrap_or("com.youssefsign.app").to_string();

    let base_url = detect_base_url(&headers);
    let ipa_url = format!("{}/files/{}/app.ipa", base_url, id);

    let mut asset = plist::Dictionary::new();
    asset.insert("kind".into(), plist::Value::String("software-package".into()));
    asset.insert("url".into(), plist::Value::String(ipa_url));

    let mut metadata = plist::Dictionary::new();
    metadata.insert("bundle-identifier".into(), plist::Value::String(bundle_id));
    metadata.insert("bundle-version".into(), plist::Value::String("1.0".into()));
    metadata.insert("kind".into(), plist::Value::String("software".into()));
    metadata.insert("title".into(), plist::Value::String(app_name));

    let mut item = plist::Dictionary::new();
    item.insert("assets".into(), plist::Value::Array(vec![plist::Value::Dictionary(asset)]));
    item.insert("metadata".into(), plist::Value::Dictionary(metadata));

    let mut root = plist::Dictionary::new();
    root.insert("items".into(), plist::Value::Array(vec![plist::Value::Dictionary(item)]));

    let mut xml_buf = Vec::new();
    if plist::Value::Dictionary(root).to_writer_xml(&mut xml_buf).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Plist error").into_response();
    }
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/xml")], xml_buf).into_response()
}

