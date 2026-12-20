import pathlib

def test_corpus_loads():
    data = (pathlib.Path(__file__).parent / 'data' / 'corpus_sample.bin').read_bytes()
    assert len(data) > 0
