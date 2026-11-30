package tsuki.site.id

import kotlinx.coroutines.test.runTest
import okhttp3.CookieJar
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import tsuki.MangaLoaderContext
import tsuki.MangaParser
import tsuki.bitmap.Bitmap
import tsuki.config.ConfigKey
import tsuki.config.MangaSourceConfig
import tsuki.model.ContentRating
import tsuki.model.Manga
import tsuki.model.MangaListFilter
import tsuki.model.MangaParserSource
import tsuki.model.MangaSource
import tsuki.model.MangaState
import tsuki.model.RATING_UNKNOWN
import tsuki.model.SortOrder
import tsuki.site.id.nsfw.Luvyaa
import java.text.SimpleDateFormat
import java.util.Locale

class LuvyaaTest {

    private fun createMockContext(handler: (String) -> String): MangaLoaderContext {
        val mockConfig = object : MangaSourceConfig {
            @Suppress("UNCHECKED_CAST")
            override fun <T> get(key: ConfigKey<T>): T = key.defaultValue
        }
        val client = OkHttpClient.Builder()
            .addInterceptor(Interceptor { chain ->
                val url = chain.request().url.toString()
                Response.Builder()
                    .request(chain.request())
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(handler(url).toResponseBody("text/html; charset=utf-8".toMediaType()))
                    .build()
            })
            .build()

        return object : MangaLoaderContext() {
            override val httpClient: OkHttpClient = client
            override val cookieJar: CookieJar = CookieJar.NO_COOKIES
            override fun newParserInstance(source: MangaSource): MangaParser = throw UnsupportedOperationException()
            override fun getParserSources(): List<MangaSource> = emptyList()
            override suspend fun evaluateJs(script: String): String = ""
            override suspend fun evaluateJs(baseUrl: String, script: String): String = ""
            override fun getConfig(source: MangaSource): MangaSourceConfig = mockConfig
            override fun getDefaultUserAgent(): String = "TestUA"
            override fun redrawImageResponse(response: Response, redraw: (Bitmap) -> Bitmap): Response = response
            override fun createBitmap(width: Int, height: Int): Bitmap = throw UnsupportedOperationException()
        }
    }

    @Test
    fun testGetListPageSearchUsesRootQueryAndPageParam() = runTest {
        val requestedUrls = mutableListOf<String>()
        val parser = Luvyaa(createMockContext { url ->
            requestedUrls.add(url)
            """
            <html><body>
              <div class="listupd">
                <div class="bs"><div class="bsx">
                  <a href="https://v6.luvyaa.co/manga/test-series/" title="Test Series">
                    <img data-src="https://v6.luvyaa.co/wp-content/uploads/cover.jpg?resize=200,300" />
                  </a>
                </div></div>
              </div>
            </body></html>
            """.trimIndent()
        })

        val result = parser.getListPage(2, SortOrder.UPDATED, MangaListFilter(query = "test title"))
        assertEquals(listOf("https://v6.luvyaa.co/?s=test+title&page=2"), requestedUrls)
        assertEquals(1, result.size)
        assertEquals("Test Series", result[0].title)
        assertEquals(ContentRating.ADULT, result[0].contentRating)
    }

    @Test
    fun testGetListPageBrowseDelegatesToMangaDirectory() = runTest {
        val requestedUrls = mutableListOf<String>()
        val parser = Luvyaa(createMockContext { url ->
            requestedUrls.add(url)
            "<html><body><div class=\"listupd\"></div></body></html>"
        })

        parser.getListPage(1, SortOrder.UPDATED, MangaListFilter())
        assertEquals(listOf("https://v6.luvyaa.co/manga/?page=1&order=update"), requestedUrls)
    }

    @Test
    fun testGetDetailsParsesV6MetadataDatesAndFiltersLockedChapters() = runTest {
        val parser = Luvyaa(createMockContext { url ->
            assertEquals("https://v6.luvyaa.co/manga/slug/", url)
            """
            <html><body>
              <h1 class="entry-title">Redesigned Title</h1>
              <div class="thumb"><img data-src="https://v6.luvyaa.co/cover.jpg" /></div>
              <div class="entry-content" itemprop="description"><p>Sinopsis singkat.</p></div>
              <div class="kh-status"><span class="status-text">Ongoing</span></div>
              <div class="meta-item">
                <span class="meta-label">Author</span>
                <span class="meta-pill">Author One</span>
              </div>
              <div class="meta-item">
                <span class="meta-label">Artist</span>
                <span class="meta-pill">Artist Two</span>
              </div>
              <div class="mgen"><a href="/genres/romance/">Romance</a><a href="/genres/drama/">Drama</a></div>
              <div id="chapterlist"><ul>
                <li><a href="https://v6.luvyaa.co/slug-ch-3/"><span class="chapternum">Chapter 3</span><span class="chapterdate">20/11/2026</span></a></li>
                <li><a href="https://v6.luvyaa.co/slug-ch-2/"><span class="chapternum">Chapter 2</span><span class="chapterdate">19/11/2026</span></a></li>
                <li><a href="https://v6.luvyaa.co/slug-ch-1/"><span class="chapternum">Chapter 1</span><span class="chapterdate">18/11/2026</span></a></li>
              </ul></div>
              <script>var lockedUrls = ["https:\/\/v6.luvyaa.co\/slug-ch-3\/", '/slug-ch-2/'];</script>
            </body></html>
            """.trimIndent()
        })

        val stub = Manga(
            id = 1L,
            url = "/manga/slug/",
            publicUrl = "https://v6.luvyaa.co/manga/slug/",
            title = "Stub",
            altTitles = emptySet(),
            coverUrl = null,
            largeCoverUrl = null,
            authors = emptySet(),
            tags = emptySet(),
            state = null,
            description = null,
            contentRating = ContentRating.ADULT,
            source = MangaParserSource.LUVYAA,
            rating = RATING_UNKNOWN,
        )

        val details = parser.getDetails(stub)
        assertEquals("Redesigned Title", details.title)
        assertEquals("Sinopsis singkat.", details.description)
        assertEquals(MangaState.ONGOING, details.state)
        assertEquals(setOf("Author One", "Artist Two"), details.authors)
        assertEquals(setOf("Romance", "Drama"), details.tags.map { it.title }.toSet())

        val chapters = details.chapters.orEmpty()
        assertEquals(1, chapters.size)
        assertEquals("Chapter 1", chapters[0].title)
        assertEquals(1f, chapters[0].number)
        val expectedDate = SimpleDateFormat("dd/MM/yyyy", Locale("id")).parse("18/11/2026")?.time
        assertEquals(expectedDate, chapters[0].uploadDate)
    }

    @Test
    fun testGetPagesExtractsTsReaderImages() = runTest {
        val parser = Luvyaa(createMockContext { url ->
            assertEquals("https://v6.luvyaa.co/slug-ch-1/", url)
            """
            <html><body>
              <script>ts_reader.run({"sources":[{"source":"Server1","images":["https://cdn.luvyaa.co/1.jpg","https://cdn.luvyaa.co/2.jpg"]}]});</script>
            </body></html>
            """.trimIndent()
        })

        val chapter = tsuki.model.MangaChapter(
            id = 10L,
            title = "Chapter 1",
            number = 1f,
            volume = 0,
            url = "/slug-ch-1/",
            scanlator = null,
            uploadDate = 0L,
            branch = null,
            source = MangaParserSource.LUVYAA,
        )

        val pages = parser.getPages(chapter)
        assertEquals(listOf("https://cdn.luvyaa.co/1.jpg", "https://cdn.luvyaa.co/2.jpg"), pages.map { it.url })
        assertTrue(pages.all { it.source == MangaParserSource.LUVYAA })
    }
}
