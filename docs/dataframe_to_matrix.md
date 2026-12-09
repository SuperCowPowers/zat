# Dataframe to Matrix (ndarray)

This documents discusses some of the design decisions made when implementing the new DataFrameToMatrix class.

- **Train/Predict Column Order:** The most important aspect of this class is that it must produce consistently ordered output between training and prediction. In particular one-hot encoding for categorical fields must keep an ordered list of categorical values that are captured during training  (fit/fit-transform) and then used during prediction (transform). SCP Labs has a great notebook describing this issue in detail [Categorical Encoding Dangers](https://nbviewer.jupyter.org/github/SuperCowPowers/scp-labs/blob/main/notebooks/Categorical_Encoding_Dangers.ipynb)

- **NaN Handling**: In general Pandas Dataframes are great about handling NaN values in a general and robust way. The same is NOT true of Scikit-Learn (see [Scikit No NaNs](https://stackoverflow.com/questions/30317119/classifiers-in-scikit-learn-that-handle-nan-null) and [Handling Missing Data](https://machinelearningmastery.com/handle-missing-data-python/)). So NaNs must be detected and handled accordingly. Specifically we propose this logic:
  - **Categorical NaNs:** The NaNs will become another category value, this simply adds 1 column to the one-hot encoding matrix and provides the handling of NaNs in a meaningful and robust way.
  - To fill **numerical NaNs**, pass a single replacement value such as `nan_replace=0` to `fit_transform`. The default is `-999`. The converter stores the value for subsequent calls to `transform`.

- By default, **normalization** scales nonconstant numeric columns using the training data's minimum and maximum. `transform` reuses those bounds, so values outside the training range can produce results outside `[0, 1]`.
- **Category Detection:** The class will provide automatic Category Detection for columns of type 'object'.
- Both methods return a NumPy array with **dtype `np.float32`**. To use another dtype, cast the returned array.

### References

- [Categorical Encoding Dangers](https://nbviewer.jupyter.org/github/SuperCowPowers/scp-labs/blob/main/notebooks/Categorical_Encoding_Dangers.ipynb)
- [Numpy NDarray](https://docs.scipy.org/doc/numpy/reference/arrays.ndarray.html)
- [Scikit-Learn No NaNs](https://stackoverflow.com/questions/30317119/classifiers-in-scikit-learn-that-handle-nan-null)
- [Handling Missing Data](https://machinelearningmastery.com/handle-missing-data-python/)
