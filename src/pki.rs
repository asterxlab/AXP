use crate::{Result, Role, tls};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use std::{ffi::OsString, path::Path};
use time::{Duration, OffsetDateTime};

const HELP: &str = "axp pki init-ca NEW_DIR
axp pki request client|server NAME NEW_DIR
axp pki sign CA_DIR client|server NAME CSR NEW_CERT DAYS";

fn params(name: &str, dns: bool, days: i64) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(if dns { vec![name.to_owned()] } else { vec![] })?;
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, name);
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::minutes(5);
    p.not_after = now + Duration::days(days);
    let mut serial = [0; 16];
    tls::provider()
        .secure_random
        .fill(&mut serial)
        .map_err(|_| "serial generation failed")?;
    p.serial_number = Some(SerialNumber::from_slice(&serial));
    Ok(p)
}

fn leaf(role: &str, name: &str, days: i64) -> Result<(Role, CertificateParams)> {
    if !(1..=365).contains(&days) {
        return Err("validity must be 1..365 days".into());
    }
    let (role, usage) = match role {
        "server" => {
            rustls::pki_types::DnsName::try_from(name)?;
            (Role::Server, ExtendedKeyUsagePurpose::ServerAuth)
        }
        "client"
            if (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
        {
            (Role::Client, ExtendedKeyUsagePurpose::ClientAuth)
        }
        _ => return Err("invalid role or name".into()),
    };
    let mut p = params(name, matches!(role, Role::Server), days)?;
    p.key_usages.push(KeyUsagePurpose::DigitalSignature);
    p.extended_key_usages.push(usage);
    Ok((role, p))
}

pub fn command(args: Vec<OsString>) -> Result<()> {
    let args = args
        .iter()
        .map(|v| v.to_str().ok_or("expected UTF-8 argument"))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    match args.as_slice() {
        ["--help"] => println!("{HELP}"),
        ["init-ca", dir] => {
            let dir = Path::new(dir);
            let mut p = params("AXP Offline CA", false, 3650)?;
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let key = KeyPair::generate()?;
            let cert = p.self_signed(&key)?;
            tls::create_private_dir(dir)?;
            tls::write_new(&dir.join("ca.key"), &key.serialize_der())?;
            tls::write_new(
                &dir.join("ca.expires"),
                p.not_after.unix_timestamp().to_string().as_bytes(),
            )?;
            tls::write_new(&dir.join("ca.cert"), cert.der())?;
        }
        ["request", role, name, dir] => {
            let dir = Path::new(dir);
            let (_, identity) = leaf(role, name, 1)?;
            let mut p = CertificateParams::default();
            p.distinguished_name = identity.distinguished_name;
            p.subject_alt_names = identity.subject_alt_names;
            let key = KeyPair::generate()?;
            let csr = p.serialize_request(&key)?;
            tls::create_private_dir(dir)?;
            tls::write_new(&dir.join(format!("{role}.key")), &key.serialize_der())?;
            tls::write_new(&dir.join(format!("{role}.csr")), csr.der())?;
        }
        ["sign", dir, role, name, csr, out, days] => {
            let dir = Path::new(dir);
            let (role, p) = leaf(role, name, days.parse()?)?;
            let data = tls::read_der(Path::new(""), csr)?;
            let mut req = CertificateSigningRequestParams::from_der(&data.as_slice().into())?;
            if req.params.distinguished_name != p.distinguished_name
                || req.params.subject_alt_names != p.subject_alt_names
            {
                return Err("CSR identity does not match requested name or role".into());
            }
            let end = tls::read_der(dir, "ca.expires")?;
            if p.not_after.unix_timestamp() > std::str::from_utf8(&end)?.parse::<i64>()? {
                return Err("certificate would outlive CA".into());
            }
            // Only the verified public key comes from the requester.
            req.params = p;
            let ca = tls::read_der(dir, "ca.cert")?;
            let key = tls::read_der(dir, "ca.key")?;
            let issuer = Issuer::from_ca_cert_der(
                &ca.as_slice().into(),
                KeyPair::try_from(key.as_slice())?,
            )?;
            let cert = req.signed_by(&issuer)?;
            if tls::check_leaf_with_ca(cert.der(), role, 0, Some(&ca))? != tls::Validity::Current {
                return Err("invalid issued certificate".into());
            }
            tls::write_new(Path::new(out), cert.der())?;
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}
