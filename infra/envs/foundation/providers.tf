provider "aws" {
  region = var.region

  # Same tags the dev root gave these resources, so importing them changes no tags.
  default_tags {
    tags = {
      Project   = "bot-defense-lab"
      ManagedBy = "terraform"
      Env       = "dev"
    }
  }
}
