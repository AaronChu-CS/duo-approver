import Foundation
import Vision

// Invoked by Python with captured stdout; activation text is never printed to Terminal.
guard CommandLine.arguments.count == 2 else { exit(1) }
let request = VNDetectBarcodesRequest()
request.symbologies = [.qr]
request.usesCPUOnly = true
do {
    try VNImageRequestHandler(url: URL(fileURLWithPath: CommandLine.arguments[1]), options: [:]).perform([request])
} catch { exit(1) }
let values = (request.results ?? []).compactMap { $0.payloadStringValue }
guard values.count == 1 else { exit(1) }
print(values[0])
