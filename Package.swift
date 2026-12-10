// swift-tools-version: 6.0
// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// At the repository root, because SwiftPM looks for a dependency's manifest
// there. The sources stay under swift/. No unsafeFlags: SwiftPM refuses a
// versioned dependency that uses them (scripts/check-swift-package.sh).

import PackageDescription

let package = Package(
    name: "Sqlpipe",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "Sqlpipe", targets: ["Sqlpipe"]),
        .library(name: "CSqlpipe", targets: ["CSqlpipe"]),
    ],
    targets: [
        .target(
            name: "CSqlpipe",
            path: "swift/Sources/CSqlpipe",
            // sqlpipe_pg.cpp requires libpq. lp_lempar.c is a Lemon template
            // that parse.c includes. sqldeep and sqlift ship in sqlpipe.cpp.
            exclude: [
                "sqlpipe_pg.cpp",
                "deepparser/lp_lempar.c",
            ],
            publicHeadersPath: "include",
            cSettings: [
                .define("SQLITE_ENABLE_SESSION"),
                .define("SQLITE_ENABLE_PREUPDATE_HOOK"),
                .define("SQLITE_ENABLE_DESERIALIZE"),
                // Resolve <liteparser.h> from the vendored deepparser sources.
                .headerSearchPath("deepparser"),
            ],
            cxxSettings: [
                .define("SQLITE_ENABLE_SESSION"),
                .define("SQLITE_ENABLE_PREUPDATE_HOOK"),
                .define("SQLITE_ENABLE_DESERIALIZE"),
                .headerSearchPath("deepparser"),
            ]
        ),
        .target(
            name: "Sqlpipe",
            dependencies: ["CSqlpipe"],
            path: "swift/Sources/Sqlpipe"
        ),
        .testTarget(
            name: "SqlpipeTests",
            dependencies: ["Sqlpipe", "CSqlpipe"],
            path: "swift/Tests/SqlpipeTests"
        ),
    ],
    cxxLanguageStandard: .cxx2b
)
