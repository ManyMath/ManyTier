// Shared C source for the iOS and macOS plugin frameworks.
//
// The node lives in libzerotier_ffi (the Rust crate in ../rust), which the
// podspec force-links into the framework via -force_load. This file only has
// to make the framework non-empty so Xcode is happy compiling it.

void zerotier_flutter_keep_alive(void) {}
