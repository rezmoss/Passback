//! Import and export on a real vault: every format read into items with the right
//! types, secrecy and folders; imports all-or-nothing; exports round-trip.

use std::io::Write;

use passback_crypto::kdf::KdfParams;
use passback_vault::{
    Unlock, Vault, VaultError,
    item::{FieldKind, Item, ItemType},
    paths::Paths,
    transfer::{Format, ImportError, ImportSet, read_json, read_pbv},
};
use zeroize::Zeroizing;

const NOW: u64 = 1_780_272_000_000;

fn setup() -> (tempfile::TempDir, Vault) {
    let d = tempfile::tempdir().unwrap();
    let (v, _) = Vault::init(Paths::under(d.path(), false), "pw", None, true, KdfParams::MIN, 1).unwrap();
    (d, v)
}

fn read(format: Format, data: &[u8]) -> ImportSet {
    format.read(data).unwrap_or_else(|e| panic!("{format:?}: {e}"))
}

fn by_title<'a>(set: &'a ImportSet, title: &str) -> &'a Item {
    &set.items
        .iter()
        .find(|i| i.item.title == title)
        .unwrap_or_else(|| panic!("no {title}"))
        .item
}

/// (label, kind, value) of every field.
fn fields(item: &Item) -> Vec<(String, FieldKind, String)> {
    item.fields
        .iter()
        .map(|f| (f.label.clone(), f.kind.clone(), f.value.to_string()))
        .collect()
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in files {
        w.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

const TOTP: &str = "otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP&issuer=Ex";

#[test]
fn bitwarden_items_keep_types_secrets_and_folders() {
    let data = br#"{"encrypted":false,
      "folders":[{"id":"f1","name":"Work/Dev"}],
      "items":[
        {"id":"a","type":1,"name":"GitHub","folderId":"f1","favorite":true,"notes":"PB-CANARY-note",
         "creationDate":"2024-01-01T00:00:00.000Z","revisionDate":"2024-02-01T00:00:00.000Z",
         "login":{"username":"rez","password":"PB-CANARY-pw","totp":"otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP&issuer=Ex",
                  "uris":[{"uri":"https://github.com"}]},
         "fields":[{"name":"recovery","value":"PB-CANARY-hidden","type":1},
                   {"name":"color","value":"blue","type":0},
                   {"name":"api token","value":"PB-CANARY-tok","type":0},
                   {"name":"enabled","value":"true","type":2},
                   {"name":"linked","value":null,"type":3,"linkedId":100}],
         "passwordHistory":[{"password":"old"}]},
        {"id":"b","type":3,"name":"Visa","card":{"cardholderName":"R M","number":"4111","expMonth":"4","expYear":"2030","code":"123","brand":"Visa"}},
        {"id":"c","type":4,"name":"Me","identity":{"firstName":"Rez","lastName":"M","email":"r@example.com","ssn":"PB-CANARY-ssn"}},
        {"id":"d","type":2,"name":"Note","notes":"hello","secureNote":{"type":0}},
        {"id":"e","type":5,"name":"Key","sshKey":{"privateKey":"PB-CANARY-key","publicKey":"ssh-ed25519 AAAA","keyFingerprint":"SHA256:x"}},
        {"id":"f","type":1,"name":"Gone","deletedDate":"2024-03-01T00:00:00.000Z","login":{}},
        {"id":"g","type":9,"name":"Future"}
      ]}"#;
    let set = read(Format::Bitwarden, data);
    assert_eq!(set.items.len(), 6);
    let gh = by_title(&set, "GitHub");
    assert_eq!(gh.kind, ItemType::Login);
    assert_eq!(gh.folder.as_deref(), Some("Work/Dev"));
    assert!(gh.favorite);
    assert_eq!(gh.urls[0].url, "https://github.com");
    assert_eq!(gh.created, 1_704_067_200_000);
    assert_eq!(
        fields(gh),
        [
            ("username".into(), FieldKind::Text, "rez".into()),
            ("password".into(), FieldKind::Secret, "PB-CANARY-pw".into()),
            ("one-time password".into(), FieldKind::Totp, TOTP.into()),
            ("recovery".into(), FieldKind::Secret, "PB-CANARY-hidden".into()),
            ("color".into(), FieldKind::Text, "blue".into()),
            ("api token".into(), FieldKind::Secret, "PB-CANARY-tok".into()),
            ("enabled".into(), FieldKind::Text, "true".into()),
        ]
    );
    let card = by_title(&set, "Visa");
    assert_eq!(card.field("expiry").unwrap().value.as_str(), "2030-04");
    assert!(card.is_secret(card.field("number").unwrap()) && card.is_secret(card.field("cvv").unwrap()));
    assert!(by_title(&set, "Me").field("social security number").unwrap().kind == FieldKind::Secret);
    assert_eq!(by_title(&set, "Key").kind, ItemType::SshKey);
    assert!(by_title(&set, "Gone").trashed_at.is_some());
    assert!(set.skipped.iter().any(|s| s.contains("unknown Bitwarden type 9")));
    assert!(set.skipped.iter().any(|s| s.contains("password history of 1")));
    // No skip note quotes a value.
    assert!(!format!("{:?}", set.skipped).contains("CANARY"));

    for encrypted in [
        &br#"{"encrypted":true,"items":[]}"#[..],
        br#"{"passwordProtected":true,"items":[]}"#,
    ] {
        assert!(matches!(
            Format::Bitwarden.read(encrypted),
            Err(ImportError::Unsupported(_))
        ));
    }
    assert!(matches!(
        Format::Bitwarden.read(b"{\"items\": 5}"),
        Err(ImportError::Format { .. })
    ));
}

#[test]
fn keepass_xml_groups_secrets_otp_attachments_and_references() {
    use base64::Engine;
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(b"PB-CANARY-compressed").unwrap();
    let compressed = b64(&gz.finish().unwrap());
    let target_uuid = b64(&[0xc0; 16]);
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile><Meta><RecycleBinUUID>{bin}</RecycleBinUUID>
<Binaries><Binary ID="0" Compressed="True">{compressed}</Binary><Binary ID="1">{plain}</Binary></Binaries></Meta>
<Root><Group><UUID>{root}</UUID><Name>Database</Name>
 <Entry><UUID>{target_uuid}</UUID>
  <Times><CreationTime>2020-01-01T00:00:00Z</CreationTime><LastModificationTime>2021-01-01T00:00:00Z</LastModificationTime>
   <Expires>True</Expires><ExpiryTime>2030-06-15T00:00:00Z</ExpiryTime></Times>
  <Tags>a;b</Tags>
  <String><Key>Title</Key><Value>Mail &amp; more</Value></String>
  <String><Key>UserName</Key><Value>rez</Value></String>
  <String><Key>Password</Key><Value ProtectInMemory="True">PB-CANARY-kp</Value></String>
  <String><Key>URL</Key><Value>https://mail.example</Value></String>
  <String><Key>PIN code</Key><Value ProtectInMemory="True">PB-CANARY-pin</Value></String>
  <String><Key>otp</Key><Value>{totp}</Value></String>
  <Binary><Key>a.txt</Key><Value Ref="0"/></Binary>
  <Binary><Key>b.bin</Key><Value Ref="1"/></Binary>
  <History><Entry/></History>
 </Entry>
 <Group><UUID>{sub}</UUID><Name>Work</Name>
  <Entry><UUID>{other}</UUID>
   <String><Key>Title</Key><Value>Alias</Value></String>
   <String><Key>Password</Key><Value>{{REF:P@I:{hex}}}</Value></String>
   <String><Key>TimeOtp-Secret-Base32</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
   <String><Key>TimeOtp-Period</Key><Value>60</Value></String>
  </Entry>
 </Group>
 <Group><UUID>{bin}</UUID><Name>Recycle Bin</Name><Entry><String><Key>Title</Key><Value>Deleted</Value></String></Entry></Group>
</Group></Root></KeePassFile>"#,
        bin = b64(&[0xbb; 16]),
        root = b64(&[1; 16]),
        sub = b64(&[2; 16]),
        other = b64(&[3; 16]),
        plain = b64(b"\x00\x01raw"),
        totp = TOTP.replace('&', "&amp;"),
        hex = "C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0C0",
    );
    let set = read(Format::KeepassXml, xml.as_bytes());
    assert_eq!(set.items.len(), 2, "the recycle bin is skipped");
    let mail = by_title(&set, "Mail & more");
    assert_eq!(mail.folder, None, "the root group isn't a folder");
    assert_eq!(mail.tags, ["a", "b"]);
    assert_eq!(mail.expires.as_deref(), Some("2030-06-15"));
    assert_eq!(mail.created, 1_577_836_800_000);
    assert_eq!(mail.field("PIN code").unwrap().kind, FieldKind::Secret);
    assert_eq!(mail.field("one-time password").unwrap().kind, FieldKind::Totp);
    let mail_atts = &set
        .items
        .iter()
        .find(|i| i.item.title == "Mail & more")
        .unwrap()
        .attachments;
    assert_eq!(mail_atts[0].0, "a.txt");
    assert_eq!(mail_atts[0].1.as_slice(), b"PB-CANARY-compressed");
    assert_eq!(mail_atts[1].1.as_slice(), b"\x00\x01raw");
    let alias = by_title(&set, "Alias");
    assert_eq!(alias.folder.as_deref(), Some("Work"));
    let otp = alias.field("one-time password").unwrap();
    assert_eq!(otp.kind, FieldKind::Totp);
    assert!(otp.value.contains("period=60"));
    assert!(alias.field("TimeOtp-Period").is_none());
    assert!(set.skipped.iter().any(|s| s.contains("recycle bin")));

    // On import, the KeePass reference points at the new item's password field.
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let out = v.import(&vault, set, NOW).unwrap();
    let mail = out.entries.iter().find(|e| e.item.title == "Mail & more").unwrap();
    let alias = out.entries.iter().find(|e| e.item.title == "Alias").unwrap();
    let r = v
        .resolve(&alias.id, &alias.item, alias.item.field("password").unwrap())
        .unwrap();
    assert_eq!(r.value.as_str(), "PB-CANARY-kp");
    assert!(r.secret);
    let att = &mail.item.attachments[0];
    assert_eq!(
        v.read_attachment(mail, att).unwrap().as_slice(),
        b"PB-CANARY-compressed"
    );

    // Encrypted (KDBX-inner) values and other documents are refused.
    let protected = "<KeePassFile><Root><Group><Entry><String><Key>Password</Key><Value Protected=\"True\">eA==</Value></String></Entry></Group></Root></KeePassFile>";
    assert!(matches!(
        Format::KeepassXml.read(protected.as_bytes()),
        Err(ImportError::Unsupported(_))
    ));
    assert!(matches!(
        Format::KeepassXml.read(b"<html/>"),
        Err(ImportError::Format { .. })
    ));
}

#[test]
fn onepassword_1pux_vaults_sections_and_documents() {
    let export = br#"{"accounts":[{"attrs":{"accountName":"me"},"vaults":[
      {"attrs":{"name":"Private"},"items":[
        {"uuid":"u1","favIndex":1,"createdAt":1700000000,"updatedAt":1700000100,"state":"active","categoryUuid":"001",
         "details":{"loginFields":[{"value":"rez","name":"username","fieldType":"T","designation":"username"},
                                   {"value":"PB-CANARY-1p","name":"password","fieldType":"P","designation":"password"}],
                    "notesPlain":"n","sections":[{"title":"","fields":[
                      {"title":"one-time password","id":"TOTP_x","value":{"totp":"otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP&issuer=Ex"}},
                      {"title":"recovery code","id":"r","value":{"concealed":"PB-CANARY-rc"}},
                      {"title":"since","id":"d","value":{"date":1700000000}}]}],
                    "passwordHistory":[]},
         "overview":{"title":"GitHub","url":"https://github.com","tags":["dev"]}}]},
      {"attrs":{"name":"Shared"},"items":[
        {"uuid":"u2","categoryUuid":"002","state":"archived",
         "details":{"sections":[{"fields":[
            {"title":"cardholder name","id":"cardholder","value":{"string":"R M"}},
            {"title":"number","id":"ccnum","value":{"creditCardNumber":"4111"}},
            {"title":"verification number","id":"cvv","value":{"concealed":"123"}},
            {"title":"expiry date","id":"expiry","value":{"monthYear":203004}}]}]},
         "overview":{"title":"Visa"}},
        {"uuid":"u3","categoryUuid":"006",
         "details":{"documentAttributes":{"fileName":"scan.pdf","documentId":"doc1","decryptedSize":3}},
         "overview":{"title":"Scan"}}]}]}]}"#;
    let data = zip(&[("export.data", export), ("files/doc1__scan.pdf", b"PDF")]);
    let set = read(Format::OnePassword, &data);
    let gh = by_title(&set, "GitHub");
    assert_eq!(gh.folder.as_deref(), Some("Private"));
    assert!(gh.favorite);
    assert_eq!(gh.tags, ["dev"]);
    assert_eq!(gh.created, 1_700_000_000_000);
    assert_eq!(gh.field("password").unwrap().kind, FieldKind::Secret);
    assert_eq!(gh.field("one-time password").unwrap().kind, FieldKind::Totp);
    assert_eq!(gh.field("recovery code").unwrap().kind, FieldKind::Secret);
    assert_eq!(gh.field("since").unwrap().value.as_str(), "2023-11-14");
    let visa = by_title(&set, "Visa");
    assert!(visa.archived);
    assert_eq!(visa.field("expiry").unwrap().value.as_str(), "2030-04");
    assert!(visa.is_secret(visa.field("number").unwrap()));
    let scan = set.items.iter().find(|i| i.item.title == "Scan").unwrap();
    assert_eq!(scan.item.kind, ItemType::Document);
    assert_eq!(scan.attachments[0].0, "scan.pdf");
    assert_eq!(scan.attachments[0].1.as_slice(), b"PDF");

    assert!(matches!(
        Format::OnePassword.read(b"not a zip"),
        Err(ImportError::Format { .. })
    ));
    assert!(matches!(
        Format::OnePassword.read(&zip(&[("other", b"x")])),
        Err(ImportError::Format { .. })
    ));
}

#[test]
fn proton_json_and_zip_exports() {
    let doc = br#"{"version":"1.20","encrypted":false,"vaults":{
      "s1":{"name":"Personal","items":[
        {"itemId":"i1","state":1,"pinned":true,"createTime":1700000000,"modifyTime":1700000500,
         "data":{"type":"login","metadata":{"name":"Proton","note":"n"},
                 "content":{"itemUsername":"rez","itemEmail":"r@example.com","password":"PB-CANARY-pp",
                            "urls":["https://proton.me"],"totpUri":"otpauth://totp/Ex:me?secret=JBSWY3DPEHPK3PXP&issuer=Ex"},
                 "extraFields":[{"fieldName":"pin","type":"hidden","data":{"content":"PB-CANARY-pin"}}]}},
        {"itemId":"i2","state":2,"data":{"type":"alias","metadata":{"name":"Alias"},"content":{}},"aliasEmail":"a@alias.example"},
        {"itemId":"i3","state":1,"data":{"type":"creditCard","metadata":{"name":"Card"},
         "content":{"cardholderName":"R","number":"4111","expirationDate":"2030-04","verificationCode":"123"}}}]},
      "s2":{"name":"Work","items":[]}}}"#;
    for data in [doc.to_vec(), zip(&[("Proton Pass/data.json", doc)])] {
        let set = read(Format::Proton, &data);
        assert_eq!(set.items.len(), 3);
        let p = by_title(&set, "Proton");
        assert_eq!(p.folder.as_deref(), Some("Personal"));
        assert!(p.favorite);
        assert_eq!(p.field("email").unwrap().kind, FieldKind::Email);
        assert_eq!(p.field("pin").unwrap().kind, FieldKind::Secret);
        assert_eq!(p.field("one-time password").unwrap().kind, FieldKind::Totp);
        assert!(by_title(&set, "Alias").trashed_at.is_some());
        assert_eq!(
            by_title(&set, "Card").field("expiry").unwrap().value.as_str(),
            "2030-04"
        );
    }
    assert!(matches!(
        Format::Proton.read(b"-----BEGIN PGP MESSAGE-----"),
        Err(ImportError::Unsupported(_))
    ));
    assert!(matches!(
        Format::Proton.read(&zip(&[("Proton Pass/data.pgp", b"x")])),
        Err(ImportError::Unsupported(_))
    ));
}

#[test]
fn csv_presets_and_generic_columns() {
    let kp = "\u{feff}\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
              \"Root/Work\",\"Mail\",\"rez\",\"PB-CANARY-kx\",\"https://m.example\",\"multi\nline\",\"\",\"0\",\"2021-01-01T00:00:00Z\",\"2020-01-01T00:00:00Z\"\n";
    let set = read(Format::KeepassCsv, kp.as_bytes());
    let m = by_title(&set, "Mail");
    assert_eq!(m.folder.as_deref(), Some("Work"));
    assert_eq!(m.notes.as_ref().unwrap().as_str(), "multi\nline");
    assert_eq!(m.created, 1_577_836_800_000);

    let lp = "url,username,password,totp,extra,name,grouping,fav\n\
              https://a.example,rez,PB-CANARY-lp,,,A,Work\\Dev,1\n\
              http://sn,,,,PB-CANARY-note,Secret note,,0\n";
    let set = read(Format::Lastpass, lp.as_bytes());
    assert_eq!(by_title(&set, "A").folder.as_deref(), Some("Work/Dev"));
    assert!(by_title(&set, "A").favorite);
    let note = by_title(&set, "Secret note");
    assert_eq!(note.kind, ItemType::Note);
    assert!(note.urls.is_empty());

    let set = read(
        Format::Chrome,
        b"name,url,username,password,note\nsite,https://s.example,u,p,\n",
    );
    assert_eq!(
        by_title(&set, "site").field("password").unwrap().kind,
        FieldKind::Secret
    );

    let ff = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
              \"https://user@f.example:8443/login\",\"u\",\"p\",,\"\",\"{x}\",\"1600000000000\",\"1\",\"1600000001000\"\n";
    let set = read(Format::Firefox, ff.as_bytes());
    let f = by_title(&set, "f.example:8443");
    assert_eq!((f.created, f.updated), (1_600_000_000_000, 1_600_000_001_000));

    let generic =
        "Name,Login,Password,Website,Security Answer,Color\nBank,me,PB-CANARY-g,https://b.example,PB-CANARY-ans,red\n";
    let set = read(Format::Csv, generic.as_bytes());
    let b = by_title(&set, "Bank");
    assert_eq!(b.field("username").unwrap().value.as_str(), "me");
    assert_eq!(b.field("color").unwrap().kind, FieldKind::Text);
    // "security answer" isn't one of the common secret names: kept as text, but the
    // password column is a secret.
    assert_eq!(b.field("password").unwrap().kind, FieldKind::Secret);

    // A file in another layout is refused, not misread.
    for (format, data) in [
        (Format::Chrome, &b"title,user,pass\nx,y,z\n"[..]),
        (Format::Lastpass, b"name,url,username,password,note\n"),
        (Format::Csv, b"a,b,c\n1,2,3\n"),
        (Format::Csv, b"title,password\n\xff\xfe,x\n"),
    ] {
        assert!(
            matches!(format.read(data), Err(ImportError::Format { .. })),
            "{format:?}"
        );
    }
}

#[test]
fn an_import_is_all_or_nothing_and_never_reuses_ids() {
    let (d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let mut good = read(
        Format::Chrome,
        b"name,url,username,password\nA,https://a,u,p\nB,https://b,u,p\n",
    );
    // One oversized attachment fails the whole import, with the file untouched.
    good.items[1]
        .attachments
        .push(("big".into(), Zeroizing::new(vec![0; (25 << 20) + 1])));
    let before = std::fs::read(Paths::under(d.path(), false).vault).unwrap();
    assert!(matches!(
        v.import(&vault, good, NOW),
        Err(VaultError::Import(ImportError::TooLarge(_)))
    ));
    assert_eq!(std::fs::read(Paths::under(d.path(), false).vault).unwrap(), before);
    assert!(v.items().unwrap().is_empty());

    // An internal item type is refused.
    let mut hidden = read(Format::Chrome, b"name,url,username,password\nA,https://a,u,p\n");
    hidden.items[0].item.kind = ItemType::Other("generator-history".into());
    assert!(v.import(&vault, hidden, NOW).is_err());
    assert!(v.items().unwrap().is_empty());

    // Two imports of the same file: separate items, fresh ids, sane times.
    let csv = b"name,url,username,password\nA,https://a,u,p\n";
    let first = v.import(&vault, read(Format::Chrome, csv), NOW).unwrap();
    let second = v.import(&vault, read(Format::Chrome, csv), NOW).unwrap();
    assert_ne!(first.entries[0].id, second.entries[0].id);
    assert_eq!(v.items().unwrap().len(), 2);
    assert_eq!(first.entries[0].item.created, NOW, "no source time: now");
}

#[test]
fn pbv_and_json_exports_round_trip_with_attachments() {
    let (d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let mut item = Item::new(ItemType::Login, "Site", 1);
    item.push_field(
        "password",
        Zeroizing::new("PB-CANARY-x".into()),
        FieldKind::Secret,
        Default::default(),
    )
    .unwrap();
    let e = v.add_item(&vault, item, 1).unwrap();
    let e = v.attach(&e, "f.bin", b"PB-CANARY-attachment", 2).unwrap();
    let work = v.create_named_vault("Work", 3).unwrap();
    let mut other = Item::new(ItemType::Note, "Plan", 3);
    other
        .push_field(
            "ref",
            Zeroizing::new(passback_vault::refs::reference(&e.id, "title")),
            FieldKind::Text,
            Default::default(),
        )
        .unwrap();
    v.add_item(&work, other, 3).unwrap();

    let (bytes, sk, count) = v.export_pbv(None, "export-pw", true, KdfParams::MIN, NOW).unwrap();
    assert_eq!(count, 2);
    let sk = sk.unwrap();
    // The export is a different account: the vault's own password doesn't open it,
    // nor the export password without its Secret Key.
    assert!(read_pbv(&bytes, "pw", Some(&sk), None).is_err());
    assert!(read_pbv(&bytes, "export-pw", None, None).is_err());
    assert!(
        !bytes.windows(9).any(|w| w == b"PB-CANARY"),
        "export content is encrypted"
    );
    let set = read_pbv(&bytes, "export-pw", Some(&sk), None).unwrap();
    assert_eq!(set.items.len(), 2);

    let (d2, mut w) = setup();
    let target = w.default_vault().unwrap();
    let got = w.import(&target, set, NOW).unwrap();
    let site = got.entries.iter().find(|e| e.item.title == "Site").unwrap();
    assert_eq!(
        site.item.folder.as_deref(),
        Some("Personal"),
        "several vaults: vault name is the folder"
    );
    assert_eq!(site.item.field("password").unwrap().value.as_str(), "PB-CANARY-x");
    assert_eq!(
        w.read_attachment(site, &site.item.attachments[0]).unwrap().as_slice(),
        b"PB-CANARY-attachment"
    );
    let plan = got.entries.iter().find(|e| e.item.title == "Plan").unwrap();
    let r = w
        .resolve(&plan.id, &plan.item, plan.item.field("ref").unwrap())
        .unwrap();
    assert_eq!(r.value.as_str(), "Site", "the reference follows the item to its new id");

    let (json, count) = v.export_json(Some(vault)).unwrap();
    assert_eq!(count, 1);
    let set = read_json(&json).unwrap();
    assert_eq!(set.items[0].item.title, "Site");
    assert_eq!(set.items[0].attachments[0].1.as_slice(), b"PB-CANARY-attachment");
    assert_eq!(set.items[0].item.folder, None, "one vault: no folder added");
    drop((d, d2));
}

#[test]
fn reopened_after_import_everything_verifies() {
    let (d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    v.import(
        &vault,
        read(Format::Chrome, b"name,url,username,password\nA,https://a,u,p\n"),
        NOW,
    )
    .unwrap();
    drop(v);
    let unlock = Unlock {
        password: "pw",
        key_file: None,
        secret_key: None,
    };
    let (v, _) = Vault::open(Paths::under(d.path(), false), unlock).unwrap();
    assert_eq!(v.items().unwrap()[0].item.title, "A");
}

#[test]
fn an_export_carries_the_highest_hotp_counter_used_here() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let uri = "otpauth://hotp/Ex:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Ex";
    let mut ids = Vec::new();
    for t in ["One", "Two"] {
        let mut item = Item::new(ItemType::Login, t, 1);
        item.push_field("otp", Zeroizing::new(uri.into()), FieldKind::Totp, Default::default())
            .unwrap();
        ids.push(v.add_item(&vault, item, 1).unwrap());
    }
    // A code is used through "One", then "One" is purged: "Two" still says counter 0.
    let field = ids[0].item.fields[0].id.clone();
    v.use_hotp(&ids[0], &field, 2).unwrap();
    let one = v.find("One").unwrap();
    let one = v.trash(&one, 3).unwrap();
    v.purge(&one, 4).unwrap();
    let (json, _) = v.export_json(None).unwrap();
    let set = read_json(&json).unwrap();
    let exported = set.items[0].item.fields[0].value.to_string();
    assert!(
        exported.contains("counter=1"),
        "the export must not start the seed at a used counter"
    );
}

#[test]
fn an_export_refuses_to_leave_items_out() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    add_login(&mut v, "Readable");
    // An item a newer Passback wrote: this version can't read it.
    v.put(&vault, &[9; 16], br#"{"v":99,"type":"login","title":"Newer"}"#, 2)
        .unwrap();
    assert!(matches!(v.export_json(None), Err(VaultError::State(_))));
    assert!(matches!(
        v.export_pbv(None, "x", false, KdfParams::MIN, NOW),
        Err(VaultError::State(_))
    ));
}

fn add_login(v: &mut Vault, title: &str) {
    let vault = v.default_vault().unwrap();
    v.add_item(&vault, Item::new(ItemType::Login, title, 1), 1).unwrap();
}

#[test]
fn import_sets_are_checked_before_any_vault_is_touched() {
    let mut set = read(Format::Chrome, b"name,url,username,password\nA,https://a,u,p\n");
    assert!(set.check().is_ok());
    set.items[0].attachments = (0..65).map(|i| (format!("f{i}"), Zeroizing::new(vec![]))).collect();
    // More attachments than `attach` allows on one item are fine in an import (a merge
    // can produce such an item, and its export must import): the size limits hold.
    assert!(set.check().is_ok(), "65 attachments");
    set.items[0].attachments = vec![("".into(), Zeroizing::new(vec![]))];
    assert!(set.check().is_err(), "empty attachment name");
    set.items[0].attachments.clear();
    set.items[0].item.kind = ItemType::Other("hotp-counters".into());
    assert!(set.check().is_err(), "internal type");
    // Rows that don't match the header are refused, not silently cut.
    for csv in [
        &b"name,url,username,password\nSite,https://s,u,p,LOST\n"[..],
        b"name,url,username,password\nSite,https://s\n",
    ] {
        assert!(matches!(Format::Chrome.read(csv), Err(ImportError::Format { .. })));
    }
}

#[test]
fn oversized_items_are_refused_before_unlocking() {
    // A note over the 16 MiB record limit passes parsing but not the pre-unlock check.
    let big = format!(
        r#"{{"items":[{{"type":2,"name":"Big","notes":"{}"}}]}}"#,
        "a".repeat(17 << 20)
    );
    let set = read(Format::Bitwarden, big.as_bytes());
    assert_eq!(set.check(), Err(ImportError::TooLarge("an item is larger than 16 MiB")));
    // An item with more fields than any real one has is refused while it is read.
    let fields: Vec<String> = (0..1001)
        .map(|i| format!(r#"{{"name":"f{i}","value":"v","type":0}}"#))
        .collect();
    let many = format!(
        r#"{{"items":[{{"type":2,"name":"Many","fields":[{}]}}]}}"#,
        fields.join(",")
    );
    assert!(Format::Bitwarden.read(many.as_bytes()).is_err());
}

#[test]
fn the_size_check_counts_the_seal_overhead_and_collections() {
    use passback_vault::transfer::ImportItem;
    let limit = 16 * 1024 * 1024;
    let sized = |notes_len: usize| {
        let mut item = Item::new(ItemType::Note, "N", 1);
        item.notes = Some(Zeroizing::new("a".repeat(notes_len)));
        item
    };
    // Find the notes length that makes the stored item exactly `limit - 8` bytes.
    let base = sized(0).to_json().unwrap().len();
    let item = sized(limit - 8 - base);
    assert_eq!(item.to_json().unwrap().len(), limit - 8);
    let set = ImportSet {
        items: vec![ImportItem {
            item,
            attachments: vec![],
            source_id: None,
            relocated: vec![],
        }],
        skipped: vec![],
    };
    assert!(
        set.check().is_err(),
        "within 16 bytes of the limit: the sealed record would be too large"
    );
    let mut many = Item::new(ItemType::Login, "U", 1);
    for i in 0..1001 {
        many.urls.push(passback_vault::item::ItemUrl {
            url: format!("https://{i}.example"),
            match_rule: None,
            extra: Default::default(),
        });
    }
    let set = ImportSet {
        items: vec![ImportItem {
            item: many,
            attachments: vec![],
            source_id: None,
            relocated: vec![],
        }],
        skipped: vec![],
    };
    // Many URLs are fine in an item that is otherwise valid (an export may hold one):
    // only the record size limits them.
    assert!(set.check().is_ok(), "1,001 URLs in a valid item");
}

#[test]
fn the_size_check_measures_the_times_import_will_write() {
    use passback_vault::transfer::ImportItem;
    let limit = 16 * 1024 * 1024;
    let sized = |notes_len: usize| {
        let mut item = Item::new(ItemType::Note, "N", 0);
        item.notes = Some(Zeroizing::new("a".repeat(notes_len)));
        item
    };
    // Exactly at the sealing limit with times 0; import writes 13-digit times.
    let base = sized(0).to_json().unwrap().len();
    let item = sized(limit - 16 - base);
    assert_eq!(item.to_json().unwrap().len(), limit - 16);
    let set = ImportSet {
        items: vec![ImportItem {
            item,
            attachments: vec![],
            source_id: None,
            relocated: vec![],
        }],
        skipped: vec![],
    };
    assert!(set.check().is_err());
}

#[test]
fn a_vault_file_imported_carries_its_hotp_high_water_mark() {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::under(d.path(), false);
    let (mut v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
    let vault = v.default_vault().unwrap();
    let uri = "otpauth://hotp/Ex:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Ex";
    let mut ids = Vec::new();
    for t in ["One", "Two"] {
        let mut item = Item::new(ItemType::Login, t, 1);
        item.push_field("otp", Zeroizing::new(uri.into()), FieldKind::Totp, Default::default())
            .unwrap();
        ids.push(v.add_item(&vault, item, 1).unwrap());
    }
    let field = ids[0].item.fields[0].id.clone();
    v.use_hotp(&ids[0], &field, 2).unwrap();
    let one = v.find("One").unwrap();
    let one = v.trash(&one, 3).unwrap();
    v.purge(&one, 4).unwrap();
    drop(v);
    // The vault file itself, read as a .pbv: "Two" still says counter 0 in it.
    let bytes = std::fs::read(&paths.vault).unwrap();
    let set = read_pbv(&bytes, "pw", sk.as_ref(), None).unwrap();
    let two = set.items.iter().find(|i| i.item.title == "Two").unwrap();
    assert!(
        two.item.fields[0].value.contains("counter=1"),
        "starts past the used counter"
    );
}

#[test]
fn an_export_of_a_valid_item_always_imports() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let mut item = Item::new(ItemType::Note, "Tagged", 1);
    item.tags = (0..1001).map(|i| format!("t{i}")).collect();
    v.add_item(&vault, item, 1).unwrap();
    let (json, _) = v.export_json(None).unwrap();
    let set = read_json(&json).unwrap();
    assert!(set.check().is_ok());
    let (_d2, mut w) = setup();
    let target = w.default_vault().unwrap();
    assert_eq!(w.import(&target, set, NOW).unwrap().entries[0].item.tags.len(), 1001);
}

#[test]
fn a_date_no_vault_accepts_is_refused_while_reading() {
    use base64::Engine;
    // KeePass time for 10000-01-01: seconds since 0001-01-01, little-endian, base64.
    let secs: u64 = 62_135_596_800 + 253_402_300_800;
    let t = base64::engine::general_purpose::STANDARD.encode(secs.to_le_bytes());
    let xml = format!(
        "<KeePassFile><Root><Group><Name>R</Name><Entry><Times><Expires>True</Expires><ExpiryTime>{t}</ExpiryTime></Times><String><Key>Title</Key><Value>x</Value></String></Entry></Group></Root></KeePassFile>"
    );
    assert!(matches!(
        Format::KeepassXml.read(xml.as_bytes()),
        Err(ImportError::Format { .. })
    ));
}

#[test]
fn references_inside_notes_are_carried_through_an_export() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let mut a = Item::new(ItemType::Login, "A", 1);
    a.push_field(
        "password",
        Zeroizing::new("PB-CANARY-a".into()),
        FieldKind::Secret,
        Default::default(),
    )
    .unwrap();
    let a = v.add_item(&vault, a, 1).unwrap();
    let mut b = Item::new(ItemType::Note, "B", 1);
    b.notes = Some(Zeroizing::new(passback_vault::refs::reference(
        &a.id,
        &a.item.fields[0].id,
    )));
    let b = v.add_item(&vault, b, 1).unwrap();
    let mut c = Item::new(ItemType::Login, "C", 1);
    c.push_field(
        "via",
        Zeroizing::new(passback_vault::refs::reference(&b.id, "notes")),
        FieldKind::Text,
        Default::default(),
    )
    .unwrap();
    v.add_item(&vault, c, 1).unwrap();
    let (json, _) = v.export_json(None).unwrap();
    let (_d2, mut w) = setup();
    let target = w.default_vault().unwrap();
    w.import(&target, read_json(&json).unwrap(), NOW).unwrap();
    let c = w.find("C").unwrap();
    let r = w.resolve(&c.id, &c.item, c.item.field("via").unwrap()).unwrap();
    assert_eq!(
        r.value.as_str(),
        "PB-CANARY-a",
        "the reference in B's notes was carried too"
    );
}

#[test]
fn every_json_export_that_succeeds_reads_back() {
    for depth in [100usize, 120, 122, 123, 124, 125, 126] {
        let (_d, mut v) = setup();
        let vault = v.default_vault().unwrap();
        let mut item = Item::new(ItemType::Note, "Deep", 1);
        let mut x = serde_json::Value::Null;
        for _ in 0..depth {
            x = serde_json::Value::Array(vec![x]);
        }
        item.extra.insert("deep".into(), x);
        if v.add_item(&vault, item, 1).is_err() {
            continue; // too deep for an item at all
        }
        if let Ok((json, _)) = v.export_json(None) {
            assert!(read_json(&json).is_ok(), "an export at depth {depth} must import");
        }
    }
}

#[test]
fn import_errors_never_quote_the_item() {
    use base64::Engine;
    let secs: u64 = 62_135_596_800 + 253_402_300_800;
    let t = base64::engine::general_purpose::STANDARD.encode(secs.to_le_bytes());
    let xml = format!(
        "<KeePassFile><Root><Group><Name>R</Name><Entry><Times><Expires>True</Expires><ExpiryTime>{t}</ExpiryTime></Times><String><Key>Title</Key><Value>PB-CANARY-title</Value></String></Entry></Group></Root></KeePassFile>"
    );
    let e = Format::KeepassXml.read(xml.as_bytes()).unwrap_err().to_string();
    assert!(!e.contains("PB-CANARY"), "{e}");
}

#[test]
fn a_quote_left_open_never_swallows_later_rows() {
    for format in [Format::Csv, Format::Chrome] {
        let data: &[u8] = if format == Format::Chrome {
            b"name,url,username,password\nA,https://a,u,\"p\nB,https://b,u,q\n"
        } else {
            b"name,password\nA,\"p\nB,q\n"
        };
        assert!(
            matches!(format.read(data), Err(ImportError::Format { .. })),
            "{format:?}"
        );
    }
    // Quotes that close are fine, embedded quotes and newlines included.
    let ok = read(Format::Csv, b"name,password,notes\nA,\"p\"\"q\",\"two\nlines\"\n");
    assert_eq!(ok.items[0].item.field("password").unwrap().value.as_str(), "p\"q");
}

#[test]
fn an_attachment_partly_missing_fails_the_export_instead_of_vanishing() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let e = v.add_item(&vault, Item::new(ItemType::Note, "Doc", 1), 1).unwrap();
    let e = v.attach(&e, "big.bin", &vec![7u8; (1 << 20) + 10], 2).unwrap();
    // One of its two chunk records deleted (raw), the other left: damage, not a detach.
    let first: [u8; 16] = hex::decode(&e.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    v.delete(&vault, &first, 3).unwrap();
    assert!(matches!(v.export_json(None), Err(VaultError::AttachmentCorrupt)));
    assert!(matches!(
        v.export_pbv(None, "x", false, KdfParams::MIN, NOW),
        Err(VaultError::AttachmentCorrupt)
    ));
}

#[test]
fn a_vault_file_with_a_partly_missing_attachment_is_refused_on_import() {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::under(d.path(), false);
    let (mut v, sk) = Vault::init(paths.clone(), "pw", None, true, KdfParams::MIN, 1).unwrap();
    let vault = v.default_vault().unwrap();
    let e = v.add_item(&vault, Item::new(ItemType::Note, "Doc", 1), 1).unwrap();
    let e = v.attach(&e, "big.bin", &vec![7u8; (1 << 20) + 10], 2).unwrap();
    let first: [u8; 16] = hex::decode(&e.item.attachments[0].chunks[0])
        .unwrap()
        .try_into()
        .unwrap();
    v.delete(&vault, &first, 3).unwrap();
    drop(v);
    let bytes = std::fs::read(&paths.vault).unwrap();
    assert!(matches!(
        read_pbv(&bytes, "pw", sk.as_ref(), None),
        Err(VaultError::AttachmentCorrupt)
    ));
}

#[test]
fn a_json_export_keeps_every_item_property() {
    let (_d, mut v) = setup();
    let vault = v.default_vault().unwrap();
    let mut item = Item::new(ItemType::Note, "Odd", 1);
    item.extra.insert("id".into(), serde_json::json!("kept as is"));
    item.extra.insert("files".into(), serde_json::json!([1, 2]));
    v.add_item(&vault, item, 1).unwrap();
    let (json, _) = v.export_json(None).unwrap();
    let set = read_json(&json).unwrap();
    let got = &set.items[0].item;
    assert_eq!(got.extra.get("id"), Some(&serde_json::json!("kept as is")));
    assert_eq!(got.extra.get("files"), Some(&serde_json::json!([1, 2])));
}

#[test]
fn a_json_export_with_a_reserved_key_is_refused() {
    let doc = br#"{"passback_export":1,"vaults":[{"name":"V","items":[{"id":"00","item":{"v":1,"type":"note","title":"T","created":1,"updated":1,"opaque":{"$serde_json::private::Number":"123"}},"files":[]}]}]}"#;
    assert!(matches!(
        Format::PassbackJson.read(doc),
        Err(ImportError::Format { .. })
    ));
}

#[test]
fn a_collection_of_the_wrong_type_is_refused_not_skipped() {
    let proton = br#"{"vaults":{"a":{"name":"A","items":[]},"b":{"name":"B","items":{"oops":1}}}}"#;
    assert!(matches!(Format::Proton.read(proton), Err(ImportError::Format { .. })));
    let onepux = zip(&[("export.data", &br#"{"accounts":[{"vaults":{"not":"a list"}}]}"#[..])]);
    assert!(matches!(
        Format::OnePassword.read(&onepux),
        Err(ImportError::Format { .. })
    ));
    let bitwarden = br#"{"folders":"oops","items":[]}"#;
    assert!(matches!(
        Format::Bitwarden.read(bitwarden),
        Err(ImportError::Format { .. })
    ));
    // Absent lists are simply empty.
    assert!(Format::Proton.read(br#"{"vaults":{"a":{"name":"A"}}}"#).is_ok());
}
