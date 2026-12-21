package com.passbundle.app

import com.passbundle.app.Sites.Place
import com.passbundle.app.Sites.Site
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

// Which site a screen's fields are filled for (Sites.kt): a login never goes
// into another site's frame on the page.
class SitesTest {
    private val page = Site("example.com", "https")
    private val frame = Site("ads.example.net", "https")

    @Test fun `a part of a page is its own site's, or that of what it's in`() {
        assertEquals(page, Sites.of("example.com", "https", null))
        assertEquals(page, Sites.of(null, null, page))
        assertEquals(page, Sites.of("", "http", page))
        assertEquals(frame, Sites.of("ads.example.net", "https", page))
        assertNull(Sites.of(null, "https", null))
        // The page's scheme is only its own.
        assertEquals(page, Sites.of("example.com", null, page))
        assertEquals(Site("ads.example.net", null), Sites.of("ads.example.net", null, page))
        assertEquals(Site("example.com", "http"), Sites.of("example.com", "http", page))
    }

    @Test fun `only the site of the field the person is in is filled`() {
        val fields = listOf(Place(page, false), Place(frame, true), Place(page, false))
        assertEquals(frame, Sites.filled(fields))
        assertEquals(page, Sites.filled(listOf(Place(frame, false), Place(page, true))))
        // An app's own field beside a page it shows.
        assertNull(Sites.filled(listOf(Place(page, false), Place(null, true))))
    }

    @Test fun `only the filled site's fields are taken`() {
        assertEquals(listOf(1), Sites.taken(listOf(Place(page, false), Place(frame, true), Place(page, false))))
        assertEquals(listOf(0, 2), Sites.taken(listOf(Place(page, true), Place(frame, false), Place(page, false))))
        // A field that names no site beside a website's is the app's own
        // (a browser's address bar, say): the website's login never goes there.
        assertEquals(listOf(0), Sites.taken(listOf(Place(page, true), Place(null, false))))
        assertEquals(listOf(1), Sites.taken(listOf(Place(page, false), Place(null, true))))
        assertEquals(emptyList<Int>(), Sites.taken(emptyList()))
    }

    @Test fun `with no field said to be the one, the first website's`() {
        val addressBar = Place(null, false)
        assertEquals(page, Sites.filled(listOf(addressBar, Place(page, false), Place(frame, false))))
        assertNull(Sites.filled(listOf(addressBar)))
        assertNull(Sites.filled(emptyList()))
    }
}
