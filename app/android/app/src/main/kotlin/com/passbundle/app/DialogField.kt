package com.passbundle.app

import android.app.AlertDialog
import android.widget.EditText

/**
 * Puts a field in one of PassBundle's own dialogs, before it shows, in line
 * with the dialog's words: Android's dialogs leave a view that isn't theirs
 * no room at the sides.
 */
internal fun AlertDialog.setField(field: EditText) {
    val side = field.resources.getDimensionPixelSize(R.dimen.dialog_field_side)
    setView(field, side, 0, side, 0)
}
