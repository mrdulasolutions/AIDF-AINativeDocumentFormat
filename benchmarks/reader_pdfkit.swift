// Process only generated fixtures in a private temporary directory.
import CryptoKit
import Foundation
import PDFKit

enum FixtureError: Error { case invalidPage, renderFailed, unreadable, saveFailed }

func openDocument(_ url: URL) throws -> PDFDocument {
    guard let doc = PDFDocument(url: url), doc.pageCount > 0, !doc.isLocked else {
        throw FixtureError.unreadable
    }
    return doc
}

func pixels(_ page: PDFPage, fixture: Bool) throws -> Data {
    let box = page.bounds(for: .mediaBox)
    guard box.origin == .zero, page.rotation == 0,
          box.width > 0 && box.width <= 8192, box.height > 0 && box.height <= 8192,
          !fixture || box.size == CGSize(width: 612, height: 792)
    else { throw FixtureError.invalidPage }
    let width = Int(ceil(box.width * 2)), height = Int(ceil(box.height * 2))
    guard width * height <= 16_000_000 else { throw FixtureError.invalidPage }
    guard let ctx = CGContext(
        data: nil, width: width, height: height, bitsPerComponent: 8,
        bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { throw FixtureError.renderFailed }
    ctx.setFillColor(gray: 1, alpha: 1)
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    ctx.scaleBy(x: 2, y: 2)
    page.draw(with: .mediaBox, to: ctx)
    ctx.flush()
    guard let pixels = ctx.data else { throw FixtureError.renderFailed }
    let data = Data(bytes: pixels, count: ctx.bytesPerRow * height)
    guard !fixture || data.contains(where: { $0 < 245 }) else { throw FixtureError.renderFailed }
    return data
}

func render(_ doc: PDFDocument) throws -> [Data] {
    return try (0..<doc.pageCount).map { i in
        guard let page = doc.page(at: i) else { throw FixtureError.invalidPage }
        return try pixels(page, fixture: true)
    }
}

func hashes(_ pages: [Data]) -> [String] {
    pages.map { data in SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
}

// Summarize any pixel delta without writing images or extracted text to the log.
func diagnose(_ label: String, _ original: [Data], _ actual: [Data], _ doc: PDFDocument) throws {
    guard original != actual else { return }
    let repeated = try render(doc)
    print("\(label) pages=\(actual.count)/\(original.count) repeatStable=\(actual == repeated)")
    for (index, pair) in zip(original, actual).enumerated() where pair.0 != pair.1 {
        let left = [UInt8](pair.0), right = [UInt8](pair.1)
        var changed = 0, peak = 0, minX = 1224, minY = 1584, maxX = 0, maxY = 0
        for i in stride(from: 0, to: left.count, by: 4) {
            if left[i] == right[i] && left[i+1] == right[i+1] &&
               left[i+2] == right[i+2] && left[i+3] == right[i+3] { continue }
            let x = i / 4 % 1224, y = i / 4 / 1224
            minX = min(minX, x); minY = min(minY, y)
            maxX = max(maxX, x); maxY = max(maxY, y)
            changed += 1
            for k in i..<(i + 4) { peak = max(peak, abs(Int(left[k]) - Int(right[k]))) }
        }
        print("\(label) page=\(index + 1) pixels=\(changed) peak=\(peak) bounds=\(minX),\(minY)-\(maxX),\(maxY)")
    }
}

func writeReport(_ url: URL, _ reference: Data, _ returned: Data,
                 _ before: [String], _ after: [String]) throws {
    let digests = hashes([reference, returned])
    let record: [String: Any] = [
        "format": "aidf-reader-v1", "dpi": 144, "reference_sha256": digests[0],
        "returned_sha256": digests[1], "reference": before, "candidate": after
    ]
    try JSONSerialization.data(withJSONObject: record, options: [.sortedKeys])
        .write(to: url, options: [.withoutOverwriting])
}

func inspect(_ path: String) throws -> (Data, [String]) {
    let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
    defer { try? handle.close() }
    let limit = 64 * 1024 * 1024
    guard let data = try handle.read(upToCount: limit + 1), data.count <= limit,
          let doc = PDFDocument(data: data), !doc.isLocked, (1...300).contains(doc.pageCount)
    else { throw FixtureError.unreadable }
    var pages: [String] = []
    for i in 0..<doc.pageCount {
        guard let page = doc.page(at: i) else { throw FixtureError.invalidPage }
        pages += hashes([try pixels(page, fixture: false)])
    }
    return (data, pages)
}

if CommandLine.arguments.dropFirst().first == "--compare" {
    guard CommandLine.arguments.count == 5 else { throw FixtureError.unreadable }
    let left = try inspect(CommandLine.arguments[2]), right = try inspect(CommandLine.arguments[3])
    try writeReport(URL(fileURLWithPath: CommandLine.arguments[4]), left.0, right.0, left.1, right.1)
    exit(0)
}

for path in CommandLine.arguments.dropFirst() {
    let dir = URL(fileURLWithPath: path)
    let source = try openDocument(dir.appendingPathComponent("source.pdf"))
    let wrapper = try openDocument(dir.appendingPathComponent("wrapped.pdf"))
    let destination = dir.appendingPathComponent("pdfkit.pdf")
    let before = try render(source), after = try render(wrapper)
    try diagnose("\(dir.lastPathComponent) wrap", before, after, wrapper)
    guard wrapper.write(to: destination) else { throw FixtureError.saveFailed }
    let reopened = try openDocument(destination)
    let saved = try render(reopened)
    try diagnose("\(dir.lastPathComponent) save", before, saved, reopened)
    let wrappedHashes = hashes(after), savedHashes = hashes(saved)
    let report = ["source": hashes(before), "wrapped": wrappedHashes, "resaved": savedHashes]
    try writeReport(dir.appendingPathComponent("reader.json"),
                    Data(contentsOf: dir.appendingPathComponent("wrapped.pdf")),
                    Data(contentsOf: destination), wrappedHashes, savedHashes)
    try JSONEncoder().encode(report).write(to: dir.appendingPathComponent("pdfkit.json"))
}
