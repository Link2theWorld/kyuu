// Draws the icon of the app from the mark: icon.swift <mark.png> <size> <out.png>
import Cocoa

let args = CommandLine.arguments
let size = Int(args[2])!
let s = CGFloat(size) / 1024
let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8, samplesPerPixel: 4,
                              hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
NSGraphicsContext.current!.imageInterpolation = .high
let tile = NSBezierPath(roundedRect: NSRect(x: 100 * s, y: 100 * s, width: 824 * s, height: 824 * s), xRadius: 185 * s, yRadius: 185 * s)
// The sky of the console.
NSGradient(starting: NSColor(red: 0.96, green: 0.91, blue: 0.92, alpha: 1), ending: NSColor(red: 0.72, green: 0.80, blue: 0.91, alpha: 1))!.draw(in: tile, angle: 90)
NSImage(contentsOfFile: args[1])!.draw(in: NSRect(x: 222 * s, y: 222 * s, width: 580 * s, height: 580 * s))
NSGraphicsContext.current!.flushGraphics()
try! bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: args[3]))
