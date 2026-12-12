import Foundation
import PDFKit

/// Takes everything out of a PDF that could reach outside the document before it is shown: a click (or
/// just a hover, page open or focus, through /AA) could otherwise tell a server that the file was read,
/// open another file or app, or hand over an embedded file.
public enum PDFSanitizer {
    static let outside: Set<String> = ["URI", "Launch", "GoToR", "GoToE", "SubmitForm", "ImportData", "JavaScript",
                                       "Thread", "Sound", "Movie", "Rendition", "Hide", "SetOCGState", "Trans", "GoTo3DView"]

    public static func stripOutsideActions(_ doc: PDFDocument) {
        for i in 0..<doc.pageCount {
            guard let page = doc.page(at: i) else { continue }
            for a in page.annotations { clean(a, on: page) }
        }
        if let root = doc.outlineRoot { cleanOutline(root) }
    }

    /// Annotations with additional actions (/AA), file attachments, or an action that is not a plain jump
    /// within the document are removed. A jump that stays is rebuilt from its destination, which drops any
    /// /Next chain behind it.
    private static func clean(_ a: PDFAnnotation, on page: PDFPage) {
        let sub = (a.type ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if sub == "FileAttachment" || a.value(forAnnotationKey: .additionalActions) != nil || a.url != nil {
            page.removeAnnotation(a); return
        }
        guard let act = a.action else { return }
        if let go = act as? PDFActionGoTo, type(of: act) == PDFActionGoTo.self, !outside.contains(act.type) {
            a.action = PDFActionGoTo(destination: go.destination)
        } else {
            page.removeAnnotation(a)
        }
    }

    private static func cleanOutline(_ item: PDFOutline) {
        if let act = item.action {
            if let go = act as? PDFActionGoTo, type(of: act) == PDFActionGoTo.self {
                item.action = PDFActionGoTo(destination: go.destination)
            } else {
                item.action = nil
            }
        }
        for i in 0..<item.numberOfChildren { if let c = item.child(at: i) { cleanOutline(c) } }
    }
}
