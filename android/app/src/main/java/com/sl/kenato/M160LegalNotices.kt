package com.sl.kenato

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun M160LegalNotices() = ThirdPartyLegalNotices(
    "kenato/licenses/m160/NOTICE.txt", "Third-party licenses (WebRTC)", "WebRTC third-party notices",
    productAcknowledgmentsPath = "kenato/licenses/m160/ACKNOWLEDGMENTS.txt",
)

@Composable
internal fun NativeLegalNotices() = ThirdPartyLegalNotices(
    "kenato/licenses/native/NOTICE.txt", "Third-party licenses (Rust)", "Native Rust third-party notices",
)

@Composable
internal fun AndroidLegalNotices() = ThirdPartyLegalNotices(
    "kenato/licenses/android/NOTICE.txt", "Third-party licenses (Android)", "Android third-party notices",
)

@Composable
private fun ThirdPartyLegalNotices(
    assetPath: String,
    label: String,
    dialogTitle: String,
    productAcknowledgmentsPath: String? = null,
) {
    var open by remember { mutableStateOf(false) }
    TextButton(onClick = { open = true }) { Text(label) }
    if (!open) return

    val context = LocalContext.current
    var sections by remember { mutableStateOf<List<String>?>(null) }
    var unavailable by remember { mutableStateOf(false) }
    LaunchedEffect(context, assetPath, productAcknowledgmentsPath) {
        try {
            sections = withContext(Dispatchers.IO) {
                val acknowledgment = productAcknowledgmentsPath?.let { path ->
                    context.assets.open(path).bufferedReader(Charsets.UTF_8).use { it.readText().trim() }
                }
                listOfNotNull(acknowledgment) + context.assets.open(assetPath)
                    .bufferedReader(Charsets.UTF_8).use { reader ->
                        reader.readLines().chunked(24).map { it.joinToString("\n") }
                    }
            }
        } catch (_: IOException) {
            unavailable = true
        }
    }

    AlertDialog(
        onDismissRequest = { open = false },
        title = { Text(dialogTitle) },
        text = {
            val content = sections
            when {
                unavailable -> Text("Third-party notices could not be loaded.")
                content == null -> Text("Loading notices…")
                else -> LazyColumn(Modifier.fillMaxWidth().heightIn(max = 400.dp)) {
                    items(content) { section ->
                        SelectionContainer {
                            Text(section, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { open = false }) { Text("Close") } },
    )
}
