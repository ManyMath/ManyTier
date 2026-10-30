#
# To learn more about a Podspec see http://guides.cocoapods.org/syntax/podspec.html.
# Run `pod lib lint zerotier_flutter.podspec` to validate before publishing.
#
Pod::Spec.new do |s|
  s.name             = 'zerotier_flutter'
  s.version          = '0.0.2'
  s.summary          = 'ZeroTier V1 native library for package:zerotier in Flutter apps.'
  s.description      = <<-DESC
Builds the zerotier_ffi Rust library (crate manytier-ffi) via cargokit and
links it into the zerotier_flutter plugin for use over FFI.
                       DESC
  s.homepage         = 'https://github.com/ManyMath/ManyTier'
  s.license          = { :file => '../LICENSE' }
  s.author           = 'ManyTier contributors'

  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'

  # Build the `manytier-ffi` Rust crate in ../rust (static lib) via cargokit
  # and force-link it into the plugin framework.
  s.script_phase = {
    :name => 'Build zerotier_ffi',
    :script => 'sh "$PODS_TARGET_SRCROOT/../cargokit/build_pod.sh" ../rust zerotier_ffi',
    :execution_position => :before_compile,
    :input_files => ['${BUILT_PRODUCTS_DIR}/cargokit_phony'],
    :output_files => ['${BUILT_PRODUCTS_DIR}/libzerotier_ffi.a'],
  }

  s.dependency 'Flutter'
  s.platform = :ios, '13.0'

  # Flutter.framework does not contain a i386 slice.
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386',
    'OTHER_LDFLAGS' => '-force_load ${BUILT_PRODUCTS_DIR}/libzerotier_ffi.a',
  }
  s.swift_version = '5.0'
end
