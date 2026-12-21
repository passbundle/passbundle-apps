package com.passbundle.app

/**
 * Which website a screen's fields are filled for (docs/phones.md,
 * "Autofill"). A browser can describe a page and the frames in it at once,
 * each with its own site: a login goes only into the fields of the one it's
 * for, never into another site's frame beside them. Plain functions, tested
 * on the computer (src/test, SitesTest); Fields.kt reads the sites from
 * Android's description of the screen.
 */
object Sites {
    /** A page's or a frame's site, as the browser says it: null for an app's own fields. */
    data class Site(val domain: String, val scheme: String?)

    /** What a part of the screen is from: what it says itself, else what it's inside of. */
    fun of(domain: String?, scheme: String?, around: Site?): Site? {
        if (domain.isNullOrBlank()) return around
        return Site(domain, scheme ?: around?.scheme?.takeIf { domain == around.domain })
    }

    /** One field: the site it's from, and whether the person is in it. */
    data class Place(val site: Site?, val focused: Boolean)

    /**
     * The one site whose fields are filled: the one of the field the person
     * is in. When nothing says which that is, the first website's; an app's
     * own fields (a browser's address bar, say) only where there's no page.
     */
    fun filled(fields: List<Place>): Site? {
        val focused = fields.firstOrNull { it.focused }
        return if (focused != null) focused.site else fields.firstNotNullOfOrNull { it.site }
    }

    /**
     * Which of the fields are filled (their places in the list): those of
     * the one site. A field that names no site, beside a website's, is the
     * app's own (a browser's address bar, say), never part of the page.
     */
    fun taken(fields: List<Place>): List<Int> {
        val site = filled(fields)
        return fields.indices.filter { fields[it].site == site }
    }
}
