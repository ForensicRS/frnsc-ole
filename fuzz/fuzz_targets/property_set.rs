//! `cargo +nightly fuzz run property_set`: a hostile [MS-OLEPS] property set stream (the bytes
//! of `\x05SummaryInformation` / `\x05DocumentSummaryInformation`) parsed directly, then
//! projected through every typed view. A timeout or an out-of-memory report from libFuzzer is a
//! finding, like a crash.
#![no_main]

use frnsc_ole::oleps::{
    self, DocumentSummaryInformation, MsiSummaryInformation, SummaryInformation,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(stream) = oleps::parse(data) else {
        return;
    };
    for section in &stream.sections {
        let _ = SummaryInformation::from_section(section);
        let _ = MsiSummaryInformation::from_section(section);
        let _ = DocumentSummaryInformation::from_section(section);
        let _ = section.user_defined_properties();
        let _ = format!("{section:?}");
    }
});
