import Foundation
import PDFKit

public enum PDFSanitizer {
    /// Removes annotations that point outside the document (web links, launch, other files, form submits,
    /// scripts) before it is shown; links within the document stay.
    public static func stripOutsideActions(_ doc: PDFDocument) {
        let outside: Set<String> = ["URI", "Launch", "GoToR", "GoToE", "SubmitForm", "ImportData", "JavaScript", "Thread", "Sound", "Movie", "Rendition"]
        for i in 0..<doc.pageCount {
            guard let page = doc.page(at: i) else { continue }
            for a in page.annotations {
                let act = a.action
                if a.url != nil || act is PDFActionURL || act is PDFActionRemoteGoTo || act.map({ outside.contains($0.type) }) == true {
                    page.removeAnnotation(a)
                }
            }
        }
    }
}
