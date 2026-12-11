package com.sl.kenato

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.sl.kenato.call.VoiceCapabilityQrException
import com.sl.kenato.call.VoiceCapabilityQrPhotoDecoder
import com.sl.kenato.call.VoiceCapabilityQrPhotoKind
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * User-selected image only. Never opens a camera, requests storage permissions,
 * saves the file, logs its URI/content or approves a voice capability.
 */
internal object VoiceCapabilityQrPhotoReader {
    private const val MAX_IMAGE_SIDE = 12_000
    private const val TARGET_SIDE = 1536

    fun read(context: Context, uri: Uri, expected: VoiceCapabilityQrPhotoKind): String {
        if (uri.scheme != "content") {
            throw VoiceCapabilityQrException("Only user-selected image content is supported")
        }
        val encoded = context.contentResolver.openInputStream(uri)?.use { readQrImageSnapshot(it) }
            ?: throw VoiceCapabilityQrException("Unable to read the selected image")
        val bitmap = try {
            decodeBoundedBitmap(encoded)
        } finally {
            encoded.fill(0)
        }

        try {
            val width = bitmap.width
            val height = bitmap.height
            if (width !in 64..TARGET_SIDE || height !in 64..TARGET_SIDE) {
                throw VoiceCapabilityQrException("Selected QR image dimensions are invalid")
            }
            val pixels = IntArray(width * height)
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
            return VoiceCapabilityQrPhotoDecoder.decode(width, height, pixels, expected)
        } finally {
            bitmap.recycle()
        }
    }

    private fun decodeBoundedBitmap(encoded: ByteArray): Bitmap {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(encoded, 0, encoded.size, bounds)
        if (bounds.outWidth !in 64..MAX_IMAGE_SIDE ||
            bounds.outHeight !in 64..MAX_IMAGE_SIDE
        ) {
            throw VoiceCapabilityQrException("Selected image dimensions are not supported")
        }
        var sample = 1
        while ((bounds.outWidth + sample - 1) / sample > TARGET_SIDE ||
            (bounds.outHeight + sample - 1) / sample > TARGET_SIDE
        ) {
            sample *= 2
        }
        val options = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return BitmapFactory.decodeByteArray(encoded, 0, encoded.size, options)
            ?: throw VoiceCapabilityQrException("Unable to decode the selected image")
    }
}

private const val MAX_QR_IMAGE_BYTES = 16 * 1024 * 1024

// Both BitmapFactory passes must inspect the same bounded content-provider bytes.
internal fun readQrImageSnapshot(input: InputStream, maximumBytes: Int = MAX_QR_IMAGE_BYTES): ByteArray {
    require(maximumBytes in 1..MAX_QR_IMAGE_BYTES)
    val output = ByteArrayOutputStream(minOf(maximumBytes, 8192))
    val buffer = ByteArray(8192)
    try {
        while (true) {
            val remaining = maximumBytes - output.size()
            val count = input.read(buffer, 0, minOf(buffer.size, remaining + 1))
            if (count < 0) break
            if (count == 0 || count > remaining) {
                throw VoiceCapabilityQrException("Selected image data is too large or invalid")
            }
            output.write(buffer, 0, count)
        }
        if (output.size() == 0) throw VoiceCapabilityQrException("Selected image is empty")
        return output.toByteArray()
    } finally {
        buffer.fill(0)
    }
}
