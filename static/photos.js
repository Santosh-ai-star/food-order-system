document.querySelectorAll("img[data-wiki]").forEach(async (img) => {
  const r = await fetch(
    "https://en.wikipedia.org/api/rest_v1/page/summary/" +
      encodeURIComponent(img.dataset.wiki),
  );
  const data = await r.json();
  const photo = "big" in img.dataset ? data.originalimage : data.thumbnail;
  if (photo) img.src = photo.source;
});
document.querySelector(".search")?.addEventListener("input", (e) => {
  document.querySelectorAll(".food-card").forEach((c) => {
    c.hidden = !c
      .querySelector("h3")
      .textContent.toLowerCase()
      .includes(e.target.value.toLowerCase());
  });
});
