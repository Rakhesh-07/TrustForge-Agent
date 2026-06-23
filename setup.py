from setuptools import setup, find_packages

setup(
    name="trustforge",
    version="0.1.0",
    packages=find_packages(),
    install_requires=[
        "google-adk>=2.0.0",
        "click>=8.0.0",
        "rich>=12.0.0",
        "python-dotenv>=1.0.0",
        "mcp>=0.1.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0.0",
        ]
    },
    entry_points={
        "console_scripts": [
            "trustforge=trustforge.cli:main",
        ],
    },
)
