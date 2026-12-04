# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Write the artifact JSON Schema: ``python -m techfacts.schema [OUTPUT]``."""

from techfacts.schema.artifact_schema import main

raise SystemExit(main())
