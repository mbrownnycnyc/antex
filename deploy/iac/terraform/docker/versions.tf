terraform {
  required_version = ">= 1.6.0"

  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }

  # State holds secrets (the generated env file's values are also in state). Pass
  # -backend-config=path=<DATA_DIR>/iac/docker/terraform.tfstate so state stays in a
  # data directory outside the repo, not next to the module. The .gitignore already
  # ignores *.tfstate and the generated/ directory.
  #
  # M2: on-disk state is still cleartext with the local backend. On OpenTofu, copy
  # encryption.tf.example to encryption.tf to encrypt state and plan files at rest
  # (key from ANTEX_TFSTATE_PASSPHRASE). On Terraform, use an encrypted remote backend.
  backend "local" {}
}
