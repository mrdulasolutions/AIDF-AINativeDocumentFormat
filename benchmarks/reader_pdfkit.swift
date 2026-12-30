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

func render(_ doc: PDFDocument) throws -> [String] {
    return try (0..<doc.pageCount).map { i in
        guard let page = doc.page(at: i),
              page.bounds(for: .mediaBox) == CGRect(x: 0, y: 0, width: 612, height: 792)
        else { throw FixtureError.invalidPage }
        let width = 1224, height = 1584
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
        guard data.contains(where: { $0 < 245 }) else { throw FixtureError.renderFailed }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

for path in CommandLine.arguments.dropFirst() {
    let dir = URL(fileURLWithPath: path)
    let source = try openDocument(dir.appendingPathComponent("source.pdf"))
    let wrapper = try openDocument(dir.appendingPathComponent("wrapped.pdf"))
    let destination = dir.appendingPathComponent("pdfkit.pdf")
    let before = try render(source), after = try render(wrapper)
    guard wrapper.write(to: destination) else { throw FixtureError.saveFailed }
    let saved = try render(openDocument(destination))
    let report = ["source": before, "wrapped": after, "resaved": saved]
    try JSONEncoder().encode(report).write(to: dir.appendingPathComponent("pdfkit.json"))
}
