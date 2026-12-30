// macOS-only comparison of the synthetic layout fixture before and after wrapping.
import Foundation
import PDFKit

func fail(_ reason: String) -> Never {
    FileHandle.standardError.write(Data((reason + "\n").utf8))
    exit(1)
}

func openPDF(_ path: String) -> PDFDocument {
    guard let result = PDFDocument(url: URL(fileURLWithPath: path)), !result.isLocked else {
        fail("Cannot open PDFKit test input")
    }
    return result
}

func render(_ page: PDFPage) -> Data {
    let box = page.bounds(for: .mediaBox)
    guard box.width == 612, box.height == 792 else { fail("Unexpected fixture page size") }
    let width = Int(box.width) * 2, height = Int(box.height) * 2
    guard let context = CGContext(
        data: nil, width: width, height: height, bitsPerComponent: 8,
        bytesPerRow: width * 4, space: CGColorSpaceCreateDeviceRGB(),
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { fail("Cannot allocate PDFKit test canvas") }
    context.scaleBy(x: 2, y: 2)
    context.setFillColor(gray: 1, alpha: 1)
    context.fill(box)
    page.draw(with: .mediaBox, to: context)
    context.flush()
    guard let pixels = context.data else { fail("PDFKit canvas has no pixels") }
    return Data(bytes: pixels, count: context.bytesPerRow * height)
}

guard CommandLine.arguments.count == 3 else { fail("Expected original and wrapped paths") }
let source = openPDF(CommandLine.arguments[1]), wrapped = openPDF(CommandLine.arguments[2])
let labels = ["Coffee beans", "", "Warehouse 521"]
guard source.pageCount == labels.count && wrapped.pageCount == source.pageCount else {
    fail("PDFKit page count mismatch")
}
for (i, label) in labels.enumerated() {
    guard let original = source.page(at: i), let result = wrapped.page(at: i) else {
        fail("Cannot load page \(i + 1)")
    }
    guard original.bounds(for: .mediaBox) == result.bounds(for: .mediaBox),
          original.bounds(for: .cropBox) == result.bounds(for: .cropBox),
          original.rotation == result.rotation else { fail("Page \(i + 1) geometry differs") }
    let text = original.string ?? ""
    guard text == (result.string ?? ""), label.isEmpty ? text.isEmpty : text.contains(label) else {
        fail("Page \(i + 1) text differs from the expected fixture")
    }
    let baseline = render(original)
    guard baseline == render(result) else { fail("Page \(i + 1) pixels differ") }
    guard baseline.contains(where: { $0 < 245 }) == !label.isEmpty else {
        fail("Unexpected blank or nonblank page \(i + 1)")
    }
}
print("PDFKit matched all \(labels.count) pages for text, geometry and 144 dpi rendering.")
