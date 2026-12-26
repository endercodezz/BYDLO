//! Settings → Components: versions and licenses of the engines in the release archive (ADR-0013).
use super::{ComponentRow, Desktop};
use bydlo_runtime::components::{Id, Package, external_openvpn};
use slint::{ModelRc, VecModel};

/// Every catalog entry of this platform, in the order shown in Settings.
const SHOWN: [(Id, &str); 7] = [
    (Id::SingBox, "sing-box"),
    (Id::Xray, "Xray"),
    (Id::AmneziaWg, "AmneziaWG"),
    (Id::OpenVpn, "OpenVPN"),
    (Id::Zapret2, "zapret2"),
    (Id::Tpws, "tpws"),
    (Id::FlowsealZapret, "Flowseal zapret"),
];

pub(super) fn rows() -> Vec<ComponentRow> {
    SHOWN
        .iter()
        .filter(|(id, _)| *id != Id::OpenVpn || !external_openvpn())
        .filter_map(|&(id, name)| {
            let package = Package::current(id).ok()?;
            Some(ComponentRow {
                name: name.into(),
                details: format!("{} · {}", package.version(), package.license()).into(),
                bundled: package.is_bundled(),
            })
        })
        .collect()
}

pub(super) fn show(ui: &Desktop) {
    ui.set_components(ModelRc::new(VecModel::from(rows())));
}
