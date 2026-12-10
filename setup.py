# Always prefer setuptools over distutils
from setuptools import setup, find_packages
# To use a consistent encoding
from codecs import open
import os
import ast

here = os.path.abspath(os.path.dirname(__file__))
with open(os.path.join(here, 'README.md'), encoding='utf-8') as readme:
    long_description = readme.read()

# Importing during setup causes dependency issues
with open(os.path.join(here, 'cipherlens', '__init__.py'), encoding='utf-8') as f:
    for line in f:
        if line.startswith('__version__ ='):
            version = ast.literal_eval(line.split('=', 1)[1].strip())

full_dependencies = ['pillow', 'numpy', 'python-magic', 'prettytable', 'exifread', 'python-xmp-toolkit', 'stegoveritas-binwalk', 'pypng', 'apng', 'stegoveritas-pfp', 'distro']

setup(
    name='cipherlens',
    version=version,
    description='File triage, batch reports and steganography analysis.',
    long_description=long_description,
    long_description_content_type='text/markdown',
    url='https://github.com/xoabi/cipherlens',
    maintainer='xoabi',
    license='GPL-2.0',
    license_files=['LICENSE.md', 'UPSTREAM.md'],
    classifiers=[
        'Development Status :: 3 - Alpha',
        'Intended Audience :: End Users/Desktop',
        'License :: OSI Approved :: GNU General Public License v2 (GPLv2)',
        'Programming Language :: Python :: 3',
        'Operating System :: POSIX :: Linux',
        'Operating System :: Microsoft :: Windows',
        'Operating System :: MacOS',
        'Environment :: Console'
    ],
    python_requires='>=3.8',
    keywords='steg stego steganography cipherlens triage',
    packages=find_packages(exclude=['contrib', 'docs', 'tests', 'dist']),
    package_data={'website': ['static/*.html', 'static/*.css', 'static/*.js', 'README.md']},
    # Linux/macOS default installs include the original engine. Windows supports
    # portable --quick scans; full native analysis is intended for WSL/Linux.
    install_requires=[dependency + "; sys_platform != 'win32'" for dependency in full_dependencies],
    extras_require={
        'web': ['Flask>=3.0,<4'],
        'full': full_dependencies,
        'dev': full_dependencies + ['ipython','twine','pytest','python-coveralls','coverage','pytest-cov','pytest-xdist','sphinxcontrib-napoleon', 'sphinx_rtd_theme','sphinx-autodoc-typehints', 'pyOpenSSL'],
    },
    entry_points={
        'console_scripts': [
            'cipherlens = cipherlens.cli:main',
            'cipherlens-web = website.app:main',
            'cipherlens-install-deps = cipherlens.cli:install_deps',
            'cipherlens-hide-lsb = cipherlens.cli:hide_lsb',
        ],
    },
)

