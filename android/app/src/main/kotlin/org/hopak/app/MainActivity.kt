package org.hopak.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import org.hopak.app.model.HopakViewModel
import org.hopak.app.ui.HopakRoot
import org.hopak.app.ui.theme.HopakTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            HopakTheme {
                val vm: HopakViewModel = viewModel()
                HopakRoot(viewModel = vm)
            }
        }
    }
}
