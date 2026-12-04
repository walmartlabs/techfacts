#!/usr/bin/env python3
# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.


"""
Script to regenerate HTML labels from existing TechFacts artifacts.
"""

import json
from pathlib import Path
import sys

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from techfacts.models.artifact import TechFactsArtifact
from techfacts.reporting.label_generator import generate_html_label

def load_artifact(artifact_path: Path) -> TechFactsArtifact:
    """Load TechFacts artifact from JSON."""
    with open(artifact_path) as f:
        data = json.load(f)
    
    # Handle legacy cloud_services_used format (dict objects vs strings)
    # Convert detailed objects to simple strings for schema compatibility
    for component in data.get('components', []):
        if 'security_profiles' in component and 'cloud' in component['security_profiles']:
            cloud = component['security_profiles']['cloud']
            if 'cloud_services_used' in cloud and isinstance(cloud['cloud_services_used'], list):
                services = []
                for svc in cloud['cloud_services_used']:
                    if isinstance(svc, dict):
                        services.append(svc.get('name', str(svc)))
                    else:
                        services.append(svc)
                cloud['cloud_services_used'] = services
    
    return TechFactsArtifact(**data)

def extract_baseline_results(artifact: TechFactsArtifact) -> dict:
    """Extract baseline validation results from artifact.
    
    Note: Pre-existing artifacts don't store detailed validation results.
    This creates a minimal structure showing which baselines were validated,
    without specific pass/fail/manual counts.
    """
    from collections import namedtuple
    
    # Create a minimal ValidationResult-like structure that label_generator expects
    ValidationResult = namedtuple('ValidationResult', ['passed', 'failed', 'manual', 'check_results'])
    
    baseline_results = {}
    
    # Get baselines from the component's inheritance list
    component = artifact.components[0] if artifact.components else None
    if not component:
        return baseline_results
    
    baselines = component.inheritance
    baseline_compliance = component.baseline_compliance if hasattr(component, 'baseline_compliance') else {}
    
    # For each baseline, create validation results
    # Since old artifacts don't store detailed results, show baseline as validated
    # without specific counts (all zeros indicates "baseline validated, details not stored")
    for baseline_id in baselines:
        baseline_results[baseline_id] = {
            'result': ValidationResult(
                passed=0,  # Pre-existing artifacts don't store these details
                failed=0,
                manual=0,
                check_results=[]
            )
        }
    
    return baseline_results

def main():
    # Define artifacts to regenerate
    artifacts = [
        {
            'name': 'moxa-gateway',
            'artifact': 'examples/artifacts/moxa-gateway-techfacts.json',
            'label': 'examples/labels/moxa-gateway-validated-label.html',
            'bom_dir': 'examples/bom',
            'bom_prefix': 'moxa-thingspro-gateway'
        },
        {
            'name': 'rockwell-factorytalk',
            'artifact': 'examples/artifacts/rockwell-factorytalk-techfacts.json',
            'label': 'examples/labels/rockwell-factorytalk-validated-label.html',
            'bom_dir': 'examples/bom',
            'bom_prefix': 'rockwell-factorytalk-view-se'
        },
        {
            'name': 'siemens-s7-1500',
            'artifact': 'examples/artifacts/siemens-s7-1500-techfacts.json',
            'label': 'examples/labels/siemens-s7-1500-validated-label.html',
            'bom_dir': 'examples/bom',
            'bom_prefix': 'siemens-s7-1500'
        }
    ]
    
    base_dir = Path(__file__).parent.parent
    
    for config in artifacts:
        print(f"\n{'=' * 60}")
        print(f"Regenerating: {config['name']}")
        print(f"{'=' * 60}")
        
        artifact_path = base_dir / config['artifact']
        label_path = base_dir / config['label']
        bom_dir = base_dir / config['bom_dir']
        
        if not artifact_path.exists():
            print(f"⚠️  Artifact not found: {artifact_path}")
            continue
        
        # Load artifact
        print(f"Loading artifact: {artifact_path}")
        artifact = load_artifact(artifact_path)
        
        # Extract baseline results
        print(f"Extracting baseline results...")
        baseline_results = extract_baseline_results(artifact)
        
        # Generate label
        print(f"Generating HTML label: {label_path}")
        generated_path = generate_html_label(
            artifact=artifact,
            baseline_results=baseline_results,
            output_path=str(label_path),
            bom_dir=bom_dir,
            product_bom_prefix=config['bom_prefix']
        )
        
        print(f"✓ Generated: {generated_path}")
    
    print(f"\n{'=' * 60}")
    print("✓ All labels regenerated successfully!")
    print(f"{'=' * 60}\n")

if __name__ == "__main__":
    main()
