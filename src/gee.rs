use axum::{extract::Query, http::StatusCode, Json};
use gcp_auth::{CustomServiceAccount, TokenProvider};
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Deserialize)]
pub struct GeeQuery {
    pub layer: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct GeeBody {
    /// GeoJSON geometry (Polygon / MultiPolygon) desa terpilih. Kosong = tanpa clip.
    #[serde(default)]
    pub geometry: Option<Value>,
}

const SCOPE: &[&str] = &["https://www.googleapis.com/auth/earthengine"];

struct StyleCfg {
    color: &'static str,
    width: f64,
    fill: Option<&'static str>,
    pt_size: Option<u32>,
}

const S_POLY: fn(&'static str, &'static str, f64) -> StyleCfg = |c, f, w| StyleCfg {
    color: c,
    width: w,
    fill: Some(f),
    pt_size: None,
};
const S_LINE: fn(&'static str, f64) -> StyleCfg = |c, w| StyleCfg {
    color: c,
    width: w,
    fill: None,
    pt_size: None,
};
const S_PT: fn(&'static str, &'static str, u32) -> StyleCfg = |c, f, sz| StyleCfg {
    color: c,
    width: 1.0,
    fill: Some(f),
    pt_size: Some(sz),
};

fn project_id() -> String {
    std::env::var("GEE_PROJECT_ID")
        .or_else(|_| std::env::var("GEE_PROJECT"))
        .unwrap_or_else(|_| "project-gis-494114".to_string())
}

fn asset_path(name: &str) -> String {
    format!("projects/{}/assets/{name}", project_id())
}

fn bld_assets() -> Vec<String> {
    let mut out = Vec::with_capacity(45);
    let groups = [
        ("bld_Jawa_1_p", 13),
        ("bld_Jawa_2_p", 12),
        ("bld_Sumatera_1_p", 5),
        ("bld_NusaTenggara_1_p", 5),
        ("bld_Sulawesi_1_p", 4),
        ("bld_Kalimantan_1_p", 4),
    ];
    for (prefix, count) in groups {
        for i in 1..=count {
            out.push(format!("{prefix}{i:02}"));
        }
    }
    out.push("bld_Maluku_1".into());
    out.push("bld_Papua_1".into());
    out
}

fn road_assets() -> Vec<String> {
    (1..=6).map(|i| format!("roads_p{i:02}")).collect()
}

pub async fn gee_tiles(
    Query(q): Query<GeeQuery>,
    Json(body): Json<GeeBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let layer = q.layer.unwrap_or_else(|| "elevation".to_string());
    let expr = build_layer_expression(&layer, body.geometry.as_ref()).map_err(|e| {
        let code = if e.to_string().contains("tidak dikenal") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::BAD_GATEWAY
        };
        (code, Json(json!({ "error": e.to_string() })))
    })?;

    match request_tile_url(expr).await {
        Ok(url) => Ok(Json(json!({ "tileUrl": url }))),
        Err(e) => {
            eprintln!("GEE error ({layer}): {e:#}");
            Err((
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": "gagal membuat tile Earth Engine" })),
            ))
        }
    }
}

fn build_layer_expression(layer: &str, clip: Option<&Value>) -> anyhow::Result<Value> {
    let mut b = ExprBuilder::new();
    let geom_id = match clip.filter(|g| !g.is_null()) {
        Some(g) => Some(b.add_geometry(g)?),
        None => None,
    };

    let styled = match layer {
        "bangunan" => {
            let fc = b.merge_tables(&bld_assets(), geom_id.as_deref());
            b.style_fc(&fc, &S_POLY("7c2d12", "ea580c99", 0.8))
        }
        "jalan" => {
            let fc = b.merge_tables(&road_assets(), geom_id.as_deref());
            b.style_fc(&fc, &S_LINE("334155", 1.5))
        }
        "sungai" => {
            let poly = b.style_table("water_a", geom_id.as_deref(), &S_POLY("1d4ed8", "3b82f688", 1.0));
            let line = b.style_table("waterways", geom_id.as_deref(), &S_LINE("2563eb", 1.5));
            b.blend(&poly, &line)
        }
        "landuse" => b.style_table("landuse_a", geom_id.as_deref(), &S_POLY("15803d", "22c55e55", 0.8)),
        "natural" => {
            let poly = b.style_table("natural_a", geom_id.as_deref(), &S_POLY("047857", "10b98166", 0.8));
            let pt = b.style_table("natural", geom_id.as_deref(), &S_PT("064e3b", "10b981ff", 4));
            b.blend(&poly, &pt)
        }
        "railways" => b.style_table("railways", geom_id.as_deref(), &S_LINE("1e293b", 2.0)),
        "pofw" => {
            let poly = b.style_table("pofw_a", geom_id.as_deref(), &S_POLY("6d28d9", "8b5cf688", 1.0));
            let pt = b.style_table("pofw", geom_id.as_deref(), &S_PT("4c1d95", "8b5cf6ff", 5));
            b.blend(&poly, &pt)
        }
        "pois" => {
            let poly = b.style_table("pois_a", geom_id.as_deref(), &S_POLY("b45309", "f59e0b77", 0.9));
            let pt = b.style_table("pois", geom_id.as_deref(), &S_PT("78350f", "f59e0bff", 4));
            b.blend(&poly, &pt)
        }
        "traffic" => {
            let poly = b.style_table("traffic_a", geom_id.as_deref(), &S_POLY("b91c1c", "ef444477", 0.9));
            let pt = b.style_table("traffic", geom_id.as_deref(), &S_PT("7f1d1d", "ef4444ff", 4));
            b.blend(&poly, &pt)
        }
        "transport" => {
            let poly = b.style_table("transport_a", geom_id.as_deref(), &S_POLY("0f766e", "14b8a688", 1.0));
            let pt = b.style_table("transport", geom_id.as_deref(), &S_PT("134e4a", "14b8a6ff", 5));
            b.blend(&poly, &pt)
        }
        "places" => {
            let poly = b.style_table("places_a", geom_id.as_deref(), &S_POLY("475569", "00000000", 0.8));
            let pt = b.style_table("places", geom_id.as_deref(), &S_PT("0f172a", "eab308ff", 5));
            b.blend(&poly, &pt)
        }
        _ => anyhow::bail!("layer tidak dikenal"),
    };

    let result = match geom_id {
        Some(gid) => b.clip(&styled, &gid),
        None => styled,
    };
    Ok(json!({ "result": result, "values": b.values }))
}

struct ExprBuilder {
    values: Map<String, Value>,
    seq: usize,
}

impl ExprBuilder {
    fn new() -> Self {
        Self { values: Map::new(), seq: 0 }
    }

    fn push(&mut self, fname: &str, args: Value) -> String {
        let id = format!("n{}", self.seq);
        self.seq += 1;
        self.values.insert(
            id.clone(),
            json!({ "functionInvocationValue": { "functionName": fname, "arguments": args } }),
        );
        id
    }

    fn add_geometry(&mut self, geometry: &Value) -> anyhow::Result<String> {
        let fname = match geometry.get("type").and_then(|t| t.as_str()) {
            Some("Polygon") => "GeometryConstructors.Polygon",
            Some("MultiPolygon") => "GeometryConstructors.MultiPolygon",
            other => anyhow::bail!("tipe geometri tidak didukung: {other:?}"),
        };
        let coords = geometry
            .get("coordinates")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("geometri tanpa coordinates"))?;
        Ok(self.push(
            fname,
            json!({
                "coordinates": { "constantValue": coords },
                "geodesic": { "constantValue": false },
                "evenOdd": { "constantValue": true }
            }),
        ))
    }

    fn load_table(&mut self, name: &str, geom_id: Option<&str>) -> String {
        let fc = self.push(
            "Collection.loadTable",
            json!({ "tableId": { "constantValue": asset_path(name) } }),
        );
        match geom_id {
            Some(gid) => {
                let flt = self.push(
                    "Filter.intersects",
                    json!({
                        "leftField": { "constantValue": ".geo" },
                        "rightValue": { "valueReference": gid }
                    }),
                );
                self.push(
                    "Collection.filter",
                    json!({
                        "collection": { "valueReference": fc },
                        "filter": { "valueReference": flt }
                    }),
                )
            }
            None => fc,
        }
    }

    fn merge_tables(&mut self, names: &[String], geom_id: Option<&str>) -> String {
        let mut nodes: Vec<String> = names.iter().map(|n| self.load_table(n, geom_id)).collect();
        while nodes.len() > 1 {
            let mut next = Vec::with_capacity((nodes.len() + 1) / 2);
            for chunk in nodes.chunks(2) {
                if chunk.len() == 2 {
                    next.push(self.push(
                        "Collection.merge",
                        json!({
                            "collection1": { "valueReference": chunk[0] },
                            "collection2": { "valueReference": chunk[1] }
                        }),
                    ));
                } else {
                    next.push(chunk[0].clone());
                }
            }
            nodes = next;
        }
        nodes.into_iter().next().unwrap()
    }

    fn style_fc(&mut self, fc_id: &str, s: &StyleCfg) -> String {
        let mut args = Map::new();
        args.insert("collection".into(), json!({ "valueReference": fc_id }));
        args.insert("color".into(), json!({ "constantValue": s.color }));
        args.insert("width".into(), json!({ "constantValue": s.width }));
        if let Some(fill) = s.fill {
            args.insert("fillColor".into(), json!({ "constantValue": fill }));
        }
        if let Some(sz) = s.pt_size {
            args.insert("pointSize".into(), json!({ "constantValue": sz }));
            args.insert("pointShape".into(), json!({ "constantValue": "circle" }));
        }
        self.push("Collection.style", Value::Object(args))
    }

    fn style_table(&mut self, name: &str, geom_id: Option<&str>, s: &StyleCfg) -> String {
        let fc = self.load_table(name, geom_id);
        self.style_fc(&fc, s)
    }

    fn blend(&mut self, base: &str, overlay: &str) -> String {
        self.push(
            "Image.blend",
            json!({
                "bottom": { "valueReference": base },
                "top": { "valueReference": overlay }
            }),
        )
    }

    fn clip(&mut self, img: &str, geom_id: &str) -> String {
        self.push(
            "Image.clip",
            json!({
                "input": { "valueReference": img },
                "geometry": { "valueReference": geom_id }
            }),
        )
    }
}

async fn request_tile_url(expression: Value) -> anyhow::Result<String> {
    let key_json = std::env::var("GEE_KEY_JSON")
        .or_else(|_| std::env::var("GEE_SERVICE_ACCOUNT_JSON"))
        .or_else(|_| {
            let p = std::env::var("GEE_KEY_FILE").unwrap_or_else(|_| "gee-key.json".into());
            std::fs::read_to_string(p)
        })?;
    let project = project_id();
    let sa = CustomServiceAccount::from_json(&key_json)?;
    let token = sa.token(SCOPE).await?;

    let resp = reqwest::Client::new()
        .post(format!("https://earthengine.googleapis.com/v1/projects/{project}/maps"))
        .bearer_auth(token.as_str())
        .json(&json!({ "expression": expression, "fileFormat": "PNG" }))
        .send()
        .await?;

    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        anyhow::bail!("Earth Engine {status}: {text}");
    }
    let v: Value = serde_json::from_str(&text)?;
    let name = v["name"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("respons tanpa field name: {text}"))?;

    Ok(format!("https://earthengine.googleapis.com/v1/{name}/tiles/{{z}}/{{x}}/{{y}}"))
}
