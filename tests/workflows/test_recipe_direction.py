# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A request finds the same recipe in English and Spanish, and the direction the person asked for
decides between the two web recipes (OpenAgenticFramework/oaf-kernel#349).

``answer-a-webhook`` is for a request arriving at the platform; ``call-a-web-api-in-a-workflow`` is
for a call the workflow makes. The nouns of a request (``api``, ``http``, ``request``, ``endpoint``)
belong to both; the verb governing them says which one is meant. Every pair below asserts one slug
for both languages, so a change that only moves which language is wrong fails.
"""

import pytest

from oaf_kernel.workflows.recipes import (
    RECIPES_V1,
    Recipe,
    query_direction,
    search_recipes,
)

OUT = "call-a-web-api-in-a-workflow"
IN = "answer-a-webhook"
#: Posting to a webhook or an API from an unattended workflow (OpenAgenticFramework#788).
POST = "post-from-an-unattended-workflow"

#: (English, Spanish, the recipe both must answer first).
PAIRS: list[tuple[str, str, str]] = [
    # the ticket's own pair, one per direction
    ("send a request to an API", "enviar una solicitud a una API", OUT),
    ("answer a webhook", "responder a un webhook", IN),
    # outbound: the workflow reaches out
    ("call an API", "llamar a una API", OUT),
    ("call a web API", "llamar a una API web", OUT),
    ("send data to an API", "enviar datos a una API", OUT),
    ("post data to an API", "mandar datos a una API", OUT),
    ("fetch a web page", "obtener una pagina web", OUT),
    ("make an HTTP request to an API", "hacer una peticion HTTP a una API", OUT),
    ("query a REST API", "consultar una API REST", OUT),
    ("call a REST endpoint from a workflow step", "llamar a un endpoint REST desde un paso", OUT),
    ("read the API response", "leer la respuesta de la API", OUT),
    ("call an API to get a response", "llamar a una API para recibir una respuesta", OUT),
    ("the workflow calls an external service", "el flujo llama a un servicio externo", OUT),
    ("download a page from a website", "descargar una pagina de un sitio web", OUT),
    (
        "get the weather from a public API every morning",
        "consultar el clima en una API cada mañana",
        OUT,
    ),
    ("invoke a REST service", "invocar un servicio REST", OUT),
    ("download a JSON file from a URL", "descargar un archivo JSON desde una URL", OUT),
    ("call a webhook URL", "llamar a la URL de un webhook", OUT),
    # posting to a webhook is outbound, and the recipe for it says whether every run waits
    # (OpenAgenticFramework#788); it ranks before the generic API-call recipe on a tie
    ("post the result to a webhook", "enviar el resultado a un webhook", POST),
    ("push each row to an external API", "enviar cada fila a una API externa", OUT),
    ("upload a file to a server", "subir un archivo a un servidor", OUT),
    ("scrape a web page", "extraer el texto de una pagina web", OUT),
    ("check the status of a website", "revisar el estado de un sitio web", OUT),
    # inbound: something calls the workflow
    ("receive a webhook", "recibir un webhook", IN),
    ("receive a JSON request", "recibir una solicitud JSON", IN),
    ("accept a JSON request", "aceptar una solicitud JSON", IN),
    ("reply to an incoming request", "responder a una solicitud entrante", IN),
    ("send the caller an HTTP response", "enviar al llamador una respuesta HTTP", IN),
    ("send a reply to the caller", "enviar una respuesta a quien llama", IN),
    ("expose an API", "exponer una API", IN),
    ("build an API that other systems can call", "construir una API que otros puedan llamar", IN),
    (
        "create an API endpoint that receives requests",
        "crear un endpoint de API que reciba solicitudes",
        IN,
    ),
    ("start a workflow from an API request", "iniciar un flujo desde una solicitud de API", IN),
    ("trigger a workflow via an API", "disparar un flujo mediante una API", IN),
    ("an HTTP endpoint that answers", "un endpoint HTTP que responde", IN),
    # a run started from an API request is inbound, whatever a later verb sends (review on #351)
    (
        "start a workflow from an API request and send data to an agent",
        "iniciar un flujo desde una solicitud de API y enviar datos a un agente",
        IN,
    ),
    ("respond to a POST request with JSON", "responder a una peticion POST con JSON", IN),
    ("handle incoming webhooks from Stripe", "manejar webhooks entrantes de Stripe", IN),
    ("make my workflow callable over HTTP", "hacer mi flujo invocable por HTTP", IN),
    ("publish an endpoint for my workflow", "publicar un endpoint para mi flujo", IN),
    # making a thing that is called is building it (OpenAgenticFramework#768: the bench's
    # request read outbound and found the API-call recipe first)
    ("make a webhook that receives an order", "hacer un webhook que reciba un pedido", IN),
    ("make an endpoint that answers", "hacer un endpoint que responda", IN),
    # the other recipes must not move, including when a direction verb is in the request
    ("read an RSS feed", "leer un feed RSS", "read-a-feed"),
    (
        "read an RSS feed and send each entry to a webhook",
        "leer un feed RSS y enviar cada entrada a un webhook",
        "read-a-feed",
    ),
    (
        "fetch the newest entries of an RSS feed",
        "obtener las entradas nuevas de un feed RSS",
        "read-a-feed",
    ),
    ("produce a downloadable CSV", "un CSV descargable", "downloadable-file-from-an-agent"),
    (
        "collect several feeds into one file",
        "reunir varios feeds en un archivo",
        "collect-several-sources",
    ),
    ("run something every hour", "ejecutar algo cada hora", "run-on-a-schedule"),
    ("add an agent to my workflow", "agregar un agente a mi flujo", "agent-step-in-a-workflow"),
]


#: The direction each pair must read, by its recipe; the exceptions below say why they differ.
_DIRECTION_OF = {OUT: "outbound", IN: "inbound"}
DIRECTION_EXCEPTIONS: dict[str, str | None] = {
    # no verb the reader knows: the words alone answer, and the test above shows they do
    "check the status of a website": None,
    "handle incoming webhooks from Stripe": None,
    "revisar el estado de un sitio web": None,
    "manejar webhooks entrantes de Stripe": None,
    # sending each entry to a webhook IS outbound; the feed recipe still wins on its words
    "read an RSS feed and send each entry to a webhook": "outbound",
    "leer un feed RSS y enviar cada entrada a un webhook": "outbound",
    # `a quien llama` names nothing of the web, so no direction; its words still answer it
    "enviar una respuesta a quien llama": None,
    # posting to a webhook IS outbound; the posting recipe states no direction of its own
    "post the result to a webhook": "outbound",
    "enviar el resultado a un webhook": "outbound",
}


def _first(task: str) -> str | None:
    items = search_recipes(task, limit=1).items
    return items[0].slug if items else None


def test_the_reported_pair_holds_in_both_directions_at_once() -> None:
    """Both assertions in one test: a fix that swaps which one is wrong fails it."""
    assert (_first("enviar una solicitud a una API"), _first("responder a un webhook")) == (OUT, IN)


@pytest.mark.parametrize(("english", "spanish", "slug"), PAIRS, ids=[p[0] for p in PAIRS])
def test_a_request_finds_the_same_recipe_in_english_and_spanish(
    english: str, spanish: str, slug: str
) -> None:
    assert (_first(english), _first(spanish)) == (slug, slug)


@pytest.mark.parametrize(("english", "spanish", "slug"), PAIRS, ids=[p[0] for p in PAIRS])
def test_each_pair_reads_the_direction_its_recipe_says(
    english: str, spanish: str, slug: str
) -> None:
    """So a pair filed as outbound cannot pass on word scores while the reader reads nothing."""
    want = _DIRECTION_OF.get(slug)
    assert (query_direction(english), query_direction(spanish)) == (
        DIRECTION_EXCEPTIONS.get(english, want),
        DIRECTION_EXCEPTIONS.get(spanish, want),
    )


#: ``answer`` about something that is not a request: the API is a tool here, not what is being
#: answered (review on #351). No direction is read, and the inbound recipe is ruled out, so it is
#: never first, in either language.
NOT_INBOUND: list[tuple[str, str]] = [
    ("answer customer questions using an API", "responder preguntas de clientes usando una API"),
]


@pytest.mark.parametrize(("english", "spanish"), NOT_INBOUND, ids=[p[0] for p in NOT_INBOUND])
def test_answering_something_that_is_not_a_request_is_not_the_webhook_recipe(
    english: str, spanish: str
) -> None:
    assert (query_direction(english), query_direction(spanish)) == (None, None)
    assert _first(english) != IN and _first(spanish) != IN


#: A request with no web word has no direction, by design: ``answer customer questions`` and
#: ``receive a summary every morning`` must not pull the webhook recipe in. The cost is these:
#: they read no direction and are ranked by their words alone, as before this change.
NO_WEB_WORD = [
    "let another app send data to my workflow",
    "receive orders from Shopify",
    "GitHub should notify my workflow when a PR opens",
    "my workflow should be called by another app",
    "otra aplicacion llama a mi flujo",
    "use an agent to answer customer questions",
    "recibir un resumen cada mañana",
]


@pytest.mark.parametrize("task", NO_WEB_WORD)
def test_a_request_with_no_web_word_reads_no_direction(task: str) -> None:
    assert query_direction(task) is None


#: The first review round's probe on #351, 55 phrasings written without seeing the code. 50 are
#: here; the 5 left out still miss, each reading no direction and answering as before:
#: ``look up a customer in an external API``, ``my workflow should be called by another app``,
#: ``otra aplicacion llama a mi flujo``, ``obtener las noticias de un sitio web``,
#: ``combine all items into one file``.
FEED, AG, DL = "read-a-feed", "agent-step-in-a-workflow", "downloadable-file-from-an-agent"
COL, SCH, ONE = "collect-several-sources", "run-on-a-schedule", "one-file-from-many-items"
REVIEW_ROUND_1: list[tuple[str, str]] = [
    ("hit a third-party endpoint", OUT),
    ("ping a URL every few minutes", OUT),
    ("pull JSON from a REST service", OUT),
    ("submit a form to a website", OUT),
    # a notification is a post, and its recipe says whether every run waits (#788)
    ("send a notification to Slack through its API", POST),
    ("my workflow needs to talk to an API", OUT),
    ("integrate with the GitHub API", OUT),
    ("POST a payload to an external endpoint", OUT),
    ("request data from a server", OUT),
    ("conectar con una API externa", OUT),
    ("mandar un POST a un servidor", OUT),
    ("consumir una API REST", OUT),
    ("hacer una llamada a una API", OUT),
    ("pedir datos a un servicio web", OUT),
    ("enviar los resultados a un endpoint", OUT),
    ("when Stripe sends a webhook, process the order", IN),
    ("cuando Stripe envía un webhook, procesar el pedido", IN),
    ("when GitHub posts to my webhook", IN),
    ("let other systems call my workflow", IN),
    ("get a webhook from Stripe", IN),
    ("an external service calls my workflow over HTTP", IN),
    ("listen for incoming HTTP requests", IN),
    ("escuchar solicitudes HTTP entrantes", IN),
    ("publish my workflow as an API", IN),
    ("publicar mi flujo como una API", IN),
    ("run the workflow when a request arrives", IN),
    ("ejecutar el flujo cuando llega una solicitud", IN),
    ("return a JSON response to the caller", IN),
    ("devolver una respuesta JSON", IN),
    ("use an agent to answer customer questions", AG),
    ("un agente que responda preguntas", AG),
    ("get data from a spreadsheet and summarise it with an agent", AG),
    ("make an agent classify the data", AG),
    ("send each item to an agent step", AG),
    ("read blog posts from a website", FEED),
    ("read the latest posts of a blog", FEED),
    ("get the latest blog posts", FEED),
    ("follow new posts on a news site", FEED),
    ("download the RSS feed of a site", FEED),
    ("send me a CSV file I can download", DL),
    ("return a downloadable PDF", DL),
    ("devolver un archivo descargable", DL),
    ("download a CSV the agent produces", DL),
    ("pull data from several APIs into one file", COL),
    ("reunir datos de varias APIs en un archivo", COL),
    ("receive a daily summary every morning", SCH),
    ("recibir un resumen cada mañana", SCH),
    ("call an API every hour", OUT),
    ("check the status of each order every hour", SCH),
    ("send all rows as one file", ONE),
]


#: The second round's 20 new phrasings on #351. 16 are here; the 4 left out still miss and are
#: the same on main: ``Shopify envía pedidos a mi flujo`` (no recipe), ``un agente que conteste
#: cada solicitud de soporte``, ``reply to customer emails with the agent's response``, and
#: ``fetch pages from three websites into one file`` (outbound read, words pick the web recipe).
REVIEW_ROUND_2: list[tuple[str, str]] = [
    ("the agent fetches a web page and summarises it", OUT),
    ("el agente llama a una API para traer el clima", OUT),
    ("my script sends data to an external API", OUT),
    ("Zapier calls my workflow URL", IN),
    ("Twilio posts an SMS to my endpoint", IN),
    ("use an agent to answer each support request", AG),
    ("call the OpenWeather API once a day", OUT),
    ("llamar a la API de GitHub cada hora", OUT),
    ("retrieve JSON from an HTTP endpoint", OUT),
    ("my workflow waits for an HTTP call", IN),
    ("mi flujo espera una llamada HTTP", IN),
    ("forms on my site submit to the workflow", IN),
    ("read the latest entries of a news site", FEED),
    ("leer las entradas de un blog", FEED),
    ("download the agent's report as a PDF", DL),
    ("respond with a CSV file the user can download", DL),
]


@pytest.mark.parametrize(
    ("task", "slug"),
    REVIEW_ROUND_1 + REVIEW_ROUND_2,
    ids=[c[0] for c in REVIEW_ROUND_1 + REVIEW_ROUND_2],
)
def test_the_first_review_rounds_phrasings_find_their_recipe(task: str, slug: str) -> None:
    assert _first(task) == slug


#: Cases with no pair: inbound phrased only in shared nouns, where no verb says the direction and
#: the words alone have to decide, and the remaining cases of the oracle on #349.
SINGLES: list[tuple[str, str]] = [
    ("HTTP API webhook trigger", IN),
    ("an http api webhook", IN),
    ("API endpoint", IN),
    ("receive a POST at a webhook", IN),
    ("send the webhook caller an HTTP response", IN),
    ("send the caller an HTTP status", IN),
    ("enviar una respuesta HTTP", IN),
    ("respond to a caller", IN),
    ("answer a webhook request", IN),
    ("trigger from an API", IN),
    ("start workflow via API", IN),
    ("crear una API que reciba solicitudes", IN),
    ("read the posts from a feed", "read-a-feed"),
    ("classify each item with an agent step", "agent-step-in-a-workflow"),
    ("agent", "agent-step-in-a-workflow"),
]


@pytest.mark.parametrize(("task", "slug"), SINGLES, ids=[s[0] for s in SINGLES])
def test_a_request_with_no_pair_finds_its_recipe_first(task: str, slug: str) -> None:
    assert _first(task) == slug


@pytest.mark.parametrize(
    ("task", "direction"),
    [
        ("call an API", "outbound"),
        ("enviar una solicitud a una API", "outbound"),
        ("send a reply to the caller", "inbound"),
        ("crear una API que reciba solicitudes", "inbound"),
        ("start workflow via API", "inbound"),
        ("llamar a una API para recibir una respuesta", "outbound"),
        ("read an RSS feed", None),
        ("an http api webhook", None),
        ("respond to a caller", "inbound"),
        ("call", None),
        # `from` decides only after a word that starts a run: data from an API is not inbound
        ("weather data from a public API", None),
        # a determiner makes a lexicon verb a noun: `a POST`, `the call`
        ("respond to a POST request with JSON", "inbound"),
        # the run's trigger is read before any later verb
        ("start a workflow from an API request and send data to an agent", "inbound"),
        ("run the workflow when a webhook arrives and call an API", "inbound"),
        ("my workflow should be called by another app over HTTP", "inbound"),
        ("when Stripe sends a webhook, process the order", "inbound"),
        ("the API sends back a response", "outbound"),
        ("the workflow calls an external service", "outbound"),
        # getting a webhook or a request is receiving it; getting data is a call
        ("get data from an API", "outbound"),
        ("obtener datos de una API", "outbound"),
        # `request` alone is not a web word (`answer each support request`), so this says nothing
        ("get a request from a client", None),
        ("use an agent to answer each support request", None),
        # the workflow's own parts are not a third party: no turn
        ("the agent fetches a web page and summarises it", "outbound"),
        ("my script sends data to an external API", "outbound"),
        ("Twilio sends an SMS to my endpoint", "inbound"),
        # `posts` is not read as a verb (`read blog posts`), so this one is left to its words
        ("Twilio posts an SMS to my endpoint", None),
        ("another app sends JSON to an endpoint", "inbound"),
        ("get a webhook from Stripe", "inbound"),
        # `request` is a verb only as the first word; otherwise it is the noun
        ("request data from a server", "outbound"),
        # `make` builds a webhook or an endpoint, and makes a call or a request (#768)
        ("make a webhook", "inbound"),
        ("make an API call", "outbound"),
        ("make an API request", "outbound"),
        ("make a webhook call to Slack", "outbound"),
        ("hacer una llamada a una API", "outbound"),
        # `make <webhook|api>` followed by anything but a clause of being reached is a call
        ("make API GET requests to Stripe and save the result", "outbound"),
        ("make a webhook POST request to Slack when a file is uploaded", "outbound"),
        ("make the webhook post to Slack every morning", "outbound"),
        ("make webhooks to Discord with the daily summary", "outbound"),
        ("make my webhook send a message to Slack", "outbound"),
        ("make the api fetch data from Stripe", "outbound"),
        ("make an API calling Stripe", "outbound"),
        ("make a webhook to receive orders", "inbound"),
        ("hacer un webhook para recibir pedidos", "inbound"),
        ("start a workflow from an API request", "inbound"),
    ],
)
def test_the_direction_is_read_from_the_verb_and_what_it_governs(
    task: str, direction: str | None
) -> None:
    assert query_direction(task) == direction


def test_every_recipe_that_states_a_direction_has_one_for_each_side() -> None:
    """A direction ranks one web recipe over its opposite; a lone directed recipe has none."""
    directions = sorted(r.direction for r in RECIPES_V1 if r.direction is not None)
    assert directions == ["inbound", "outbound"]
    assert {r.slug for r in RECIPES_V1 if r.direction is not None} == {IN, OUT}


def test_a_recipe_for_the_opposite_direction_is_never_answered_first() -> None:
    """Even a recipe whose words match far better ranks below one that is not opposite."""
    loud = Recipe(
        slug="loud-inbound",
        title="api api",
        use_when="api request solicitud http endpoint.",
        keywords=("api", "solicitud", "request", "http", "endpoint", "enviar"),
        steps=("x",),
        direction="inbound",
    )
    quiet = Recipe(
        slug="quiet-outbound", title="q", use_when="q.", steps=("api",), direction="outbound"
    )
    found = search_recipes("enviar una solicitud a una API", recipes=(loud, quiet))
    assert [m.slug for m in found.items] == ["quiet-outbound", "loud-inbound"]


def test_an_undirected_request_ranks_as_before() -> None:
    """No direction read: plain word scores decide, so the same recipe as the words alone."""
    assert query_direction("HTTP API webhook trigger") is None
    assert _first("HTTP API webhook trigger") == IN
