// Turn a title into a URL slug.
function slug(title) {
  return title.toLowerCase().replace(/ /g, "-");
}

module.exports = { slug };
